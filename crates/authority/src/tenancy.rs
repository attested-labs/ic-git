//! Multi-tenancy: accounts, ownership, membership, votes, and pricing.
//! Design: docs/TENANCY.md.
//!
//! One rule underneath everything here: a tenant pays, in cycles, for what
//! their repo costs the shared canister, and an action that would overdraw
//! is refused before it runs. Balances are prepaid and held by this canister
//! (a deposit literally becomes canister cycles), so it can never be drained
//! by tenants; the only cycles it spends on a repo are cycles that repo's
//! owner already paid in.
//!
//! Who pays: the repo's **owner**. Members with the `Writer` role can push
//! and mint tokens against the owner's balance; `Voter` members can approve
//! commits for deploy but touch nothing else. Operators -- controllers and
//! the legacy admin allowlist -- are exempt from every charge, and repos
//! created before tenancy existed have no owner and are treated as
//! operator-owned.
//!
//! Every function that needs the caller takes it as a parameter, and time
//! goes through [`now_ns`], so all of this is unit-testable off-chain.

use crate::clock::now_ns;
use crate::mirrors::Mirror;
use ic_git_types::authority_side::PushCharge;
use ic_git_types::git_side::{Cover, Standing, MAX_CHARGED_BYTES, MAX_CHARGED_READ};
use ic_git_types::oid::{parse_oid, Oid};
use ic_git_types::wire::MAX_JOB_BYTES;
use std::collections::{BTreeMap, BTreeSet};
use candid::{CandidType, Principal};
use ic_dev_kit_rs::auth;
use serde::{Deserialize, Serialize};

// --- pricing -----------------------------------------------------------------

/// Prices in cycles. Defaults are deliberately simple round numbers above the
/// IC's own rates (a 13-node subnet stores a GiB for ~127K cycles/s, i.e.
/// ~3.7K cycles per byte-year; an ingress byte costs ~2K cycles) so the
/// canister runs at a margin rather than a loss. Operators can retune with
/// `set_pricing`; the current table is public via `get_pricing`.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Pricing {
    /// One-time fee to create a repo.
    pub create_repo: u64,
    /// Per push: a base charge plus a per-byte charge on the request body.
    pub push_base: u64,
    pub push_per_byte: u64,
    /// Storage rent, per byte of ingested pack data, per year. Charged by the
    /// hourly rent timer, pro rata.
    pub rent_per_byte_year: u64,
    /// One EVM action (a deploy or a registry publish): a threshold-ECDSA
    /// signature plus RPC outcalls. Priced above `rpc_common::SIGN_CYCLES`.
    pub evm_action: u64,
    /// One wasm install into a target canister from the deploy queue.
    pub ic_deploy: u64,
    /// The git canister's floor (crate::funding): under it, the rent
    /// timer sends the floor's worth from what tenants paid for git-side
    /// work. Optional, so a table written or sent before the field still
    /// reads and decodes: `None` is the default, and `pricing()` fills it
    /// in, so the table served always says the floor in force.
    #[serde(default)]
    pub git_canister_floor: Option<u64>,
    /// The markup on a tenant's EVM gas, in basis points of what each
    /// transaction cost on the chain (docs/EVM_GAS.md, sections 4 and 5):
    /// the gas itself is paid from the tenant's gas balance, in the chain's
    /// asset, and this covers what turning that asset back into the EOA's
    /// ETH costs. It replaces `evm_gas`, a cycles rate per unit of gas
    /// limit, which defaulted to 0 and charged nothing. Optional as the
    /// floor is: `None` reads as the default, and `pricing()` fills it in.
    #[serde(default)]
    pub gas_markup_bps: Option<u32>,
    /// ic-git's float on the chain (docs/EVM_GAS.md, section 5), each a
    /// count of transactions at the measured cost per transaction: the
    /// level a refill brings the EOA back to, the level under which it
    /// refills, and what the EOA must hold over all open gas holds for a
    /// tenant's send to go. Optional as the floor is.
    #[serde(default)]
    pub float_target_txs: Option<u32>,
    #[serde(default)]
    pub float_floor_txs: Option<u32>,
    #[serde(default)]
    pub float_margin_txs: Option<u32>,
    /// The most push fees one owner is charged in an hour (audit item 7):
    /// an allowance of this many cycles that pushes spend and that comes
    /// back evenly over the hour after. A git canister that asked for
    /// charges no push made could drain a balance no faster. It must be at
    /// least the most one push can be charged (`max_push_fee`), so every
    /// push fits in an hour. Optional as the floor is.
    #[serde(default)]
    pub push_fees_per_hour: Option<u64>,
}

pub const DEFAULT_GIT_CANISTER_FLOOR: u64 = 1_000_000_000_000;

/// 1%: a refill of the EOA through the ckETH minter costs the gas of the
/// minter's own transaction, which on a refill of a tenth of an ETH at
/// 20 gwei is under half a percent. The surplus is credited back.
pub const DEFAULT_GAS_MARKUP_BPS: u32 = 100;

/// The float, in transactions: refilled to 1000, under 500, and 10 kept
/// over open holds (docs/EVM_GAS.md, section 5).
pub const DEFAULT_FLOAT_TARGET_TXS: u32 = 1_000;
pub const DEFAULT_FLOAT_FLOOR_TXS: u32 = 500;
pub const DEFAULT_FLOAT_MARGIN_TXS: u32 = 10;

/// 2T cycles an hour, about 2 XDR: the most one push can be charged at
/// the default prices (`max_push_fee`, 1.55T) and room for many ordinary
/// ones (a push of 2 MB is charged 10B).
pub const DEFAULT_PUSH_FEES_PER_HOUR: u64 = 2_000_000_000_000;

/// The most one push can be charged at these prices: for the most bytes
/// or the longest read a push can come to (`git_side::MAX_CHARGED_BYTES`,
/// `git_side::MAX_CHARGED_READ`), and the largest deploy job
/// (`wire::MAX_JOB_BYTES`).
pub fn max_push_fee(p: &Pricing) -> u64 {
    push_cover(p).charge_job(MAX_CHARGED_BYTES, MAX_CHARGED_READ, MAX_JOB_BYTES as u64)
}

/// The hourly allowance of push fees in force: the table's, and never
/// under the most one push can be charged, so every push fits in an hour
/// under a table stored before `check_pricing` asked for that too.
fn push_fees_per_hour(p: &Pricing) -> u64 {
    p.push_fees_per_hour.unwrap_or(DEFAULT_PUSH_FEES_PER_HOUR).max(max_push_fee(p))
}

/// The most the markup may be: 100%. Past it a mistyped rate would hold
/// and charge a tenant many times what their gas cost.
pub const MAX_GAS_MARKUP_BPS: u32 = 10_000;

/// What an operator's table must hold to be taken.
pub fn check_pricing(p: &Pricing) -> Result<(), String> {
    match p.gas_markup_bps {
        Some(bps) if bps > MAX_GAS_MARKUP_BPS => Err(format!(
            "gas_markup_bps {bps} is over {MAX_GAS_MARKUP_BPS} (100%); it is in basis points, 100 is 1%"
        )),
        _ => Ok(()),
    }?;
    let target = p.float_target_txs.unwrap_or(DEFAULT_FLOAT_TARGET_TXS);
    let floor = p.float_floor_txs.unwrap_or(DEFAULT_FLOAT_FLOOR_TXS);
    if target == 0 || floor > target {
        return Err(format!(
            "the float's floor ({floor} transactions) must be at most its target ({target}), and the target over 0"
        ));
    }
    let hourly = p.push_fees_per_hour.unwrap_or(DEFAULT_PUSH_FEES_PER_HOUR);
    let most = max_push_fee(p);
    if hourly < most {
        return Err(format!(
            "push_fees_per_hour ({hourly} cycles) is under the most one push can be charged at these prices ({most}): a push that big would never be taken"
        ));
    }
    Ok(())
}

/// The gas markup in force, in basis points.
pub fn gas_markup_bps() -> u32 {
    pricing().gas_markup_bps.unwrap_or(DEFAULT_GAS_MARKUP_BPS)
}

/// The git canister's floor in force.
pub fn git_canister_floor() -> u64 {
    pricing().git_canister_floor.unwrap_or(DEFAULT_GIT_CANISTER_FLOOR)
}

impl Default for Pricing {
    fn default() -> Self {
        Pricing {
            create_repo: 1_000_000_000,
            push_base: 100_000_000,
            push_per_byte: 5_000,
            rent_per_byte_year: 5_000,
            evm_action: 50_000_000_000,
            ic_deploy: 5_000_000_000,
            git_canister_floor: Some(DEFAULT_GIT_CANISTER_FLOOR),
            gas_markup_bps: Some(DEFAULT_GAS_MARKUP_BPS),
            float_target_txs: Some(DEFAULT_FLOAT_TARGET_TXS),
            float_floor_txs: Some(DEFAULT_FLOAT_FLOOR_TXS),
            float_margin_txs: Some(DEFAULT_FLOAT_MARGIN_TXS),
            push_fees_per_hour: Some(DEFAULT_PUSH_FEES_PER_HOUR),
        }
    }
}

const PRICING_KEY: &str = "tenancy:pricing";
const YEAR_NS: u128 = 365 * 24 * 3600 * 1_000_000_000;

pub fn pricing() -> Pricing {
    let mut p: Pricing = crate::kv::get_json(PRICING_KEY).unwrap_or_default();
    p.git_canister_floor = Some(p.git_canister_floor.unwrap_or(DEFAULT_GIT_CANISTER_FLOOR));
    p.gas_markup_bps = Some(p.gas_markup_bps.unwrap_or(DEFAULT_GAS_MARKUP_BPS));
    p.float_target_txs = Some(p.float_target_txs.unwrap_or(DEFAULT_FLOAT_TARGET_TXS));
    p.float_floor_txs = Some(p.float_floor_txs.unwrap_or(DEFAULT_FLOAT_FLOOR_TXS));
    p.float_margin_txs = Some(p.float_margin_txs.unwrap_or(DEFAULT_FLOAT_MARGIN_TXS));
    p.push_fees_per_hour = Some(p.push_fees_per_hour.unwrap_or(DEFAULT_PUSH_FEES_PER_HOUR));
    p
}

pub fn set_pricing(p: Pricing) {
    crate::kv::set_json(PRICING_KEY, &p);
}

/// Settle rent every hour, then fund the git canister from what was
/// collected (crate::funding). Timers do not survive upgrades, so init
/// and post_upgrade both call this.
#[cfg(not(any(test, feature = "testing")))]
pub fn arm_rent_timer() {
    ic_cdk_timers::set_timer_interval(std::time::Duration::from_secs(3600), || async {
        let _ = charge_rent().await;
        refresh_allowance_covers(now_ns());
        let _ = crate::funding::top_up_git().await;
        let _ = crate::funding::top_up_site_hosts().await;
    });
}

#[cfg(any(test, feature = "testing"))]
pub fn arm_rent_timer() {}

// --- accounts ----------------------------------------------------------------

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, Default)]
pub struct Account {
    /// Spendable cycles.
    pub balance: u64,
    /// Lifetime totals, for the console.
    pub deposited: u64,
    pub spent: u64,
    pub created_ns: u64,
}

fn account(p: &Principal) -> Account {
    crate::records::account_get(&p.to_text()).unwrap_or_default()
}

/// Save an account, and mark its cover on the git side when the balance
/// moved it (mirrors::mark_cover): the cover is the balance rounded to its
/// top four bits (`Cover::rounded`), which a debit moves only by an
/// eighth of the balance or so. A push's charge need not move it: the git
/// side counts what it saw charged off the cover itself. Any credit (a
/// deposit, a refund) marks it too: one that only puts back what pushes
/// spent, within one rounding, would otherwise leave the git side holding
/// the cover spent though the balance is not, and refusing every push
/// until the rounded balance next moved. A credit is a deposit of at
/// least MIN_DEPOSIT, or a refund of a charge: either pays for the write
/// many times over. `was` is the balance the account was read with, by
/// the caller that then changed it: nothing waits between the two.
fn save_account(p: &Principal, was: u64, a: &Account) {
    crate::records::account_set(&p.to_text(), a);
    if Cover::rounded(was) != Cover::rounded(a.balance) || a.balance > was {
        crate::mirrors::mark_cover(p);
    }
}

fn pushes_charged_key(p: &Principal) -> String {
    format!("tenancy:pushes-charged:{p}")
}

/// The fees of every push charged (`charge`) whose git side named this
/// principal as paying, in all: what the git side counts as it sees each
/// charge answered (`Cover::charged`). Counted to the one named whoever
/// paid, so the two counts agree.
fn pushes_charged(p: &Principal) -> u64 {
    crate::kv::get_json(&pushes_charged_key(p)).unwrap_or(0)
}

fn count_charged(named: Option<Principal>, fee: u64) {
    if let Some(p) = named {
        crate::kv::set_json(&pushes_charged_key(&p), &pushes_charged(&p).saturating_add(fee));
    }
}

/// What a principal's balance covers, as the git side holds it to refuse
/// a push nobody would pay for (`Cover`): the balance, and no more than
/// what is left of the hour's push fees (`push_allowance`, audit item 7),
/// so the git side takes in no push the allowance would not pay for
/// either. The git side counts what is charged off it, and not what comes
/// back of the allowance: the cover is written again when the allowance
/// holds a charge back, an hour after, and at the hourly tick while it is
/// not whole (`refresh_allowance_covers`).
pub fn cover_of(p: &Principal) -> Cover {
    let pr = pricing();
    let pays = balance(p).min(push_allowance(p, push_fees_per_hour(&pr), now_ns()));
    Cover::of(pays, pushes_charged(p), pr.push_base, pr.push_per_byte)
}

/// The git side charges a push to the repo and names `named` as paying,
/// as its push policy says. When that is not who pays (an operator added
/// or removed as a controller, which no call here sees; a git canister
/// rolled back and upgraded again, which kept a policy without a payer),
/// the policy is marked, and the retry writes it, with the covers of both:
/// the one named counts the push as theirs (`count_charged`), and the one
/// who pays is charged it. A git side that never answered a cover names
/// nobody because it keeps no payers: its policy is not wrong for that.
pub fn payer_named(repo: &str, named: Option<Principal>) {
    if let Some(m) = meta(repo) {
        payer_named_in(repo, &m, named);
    }
}

fn payer_named_in(repo: &str, m: &RepoMeta, named: Option<Principal>) {
    let pays = payer(m);
    if pays == named || (named.is_none() && !crate::mirrors::covers_answered()) {
        return;
    }
    crate::mirrors::mark(repo, Mirror::PushPolicy);
    for p in [named, pays].into_iter().flatten() {
        crate::mirrors::mark_cover(&p);
    }
    crate::mirrors::flush_soon();
}

pub fn get_account(p: &Principal) -> Account {
    account(p)
}

pub fn balance(p: &Principal) -> u64 {
    account(p).balance
}

/// The least a call may attach to fund an account (`deposit`,
/// `deposit_for`). A deposit makes the account's row if there is none, and
/// the row is kept for good; `deposit_for` names any principal and costs
/// its caller, a canister, nothing but the call. With no minimum, a
/// canister made rows without end for nothing. This is a push's base
/// price, many times what a row costs to keep.
pub const MIN_DEPOSIT: u64 = 100_000_000;

/// Refuse attached cycles under the minimum, before any are accepted:
/// what is not accepted goes back to the caller.
pub fn check_deposit(attached: u128) -> Result<(), String> {
    if attached < u128::from(MIN_DEPOSIT) {
        return Err(format!("attach at least {MIN_DEPOSIT} cycles: this call carries {attached}"));
    }
    Ok(())
}

/// Add cycles to a principal's balance.
pub fn credit(p: &Principal, amount: u64) -> Account {
    let mut a = account(p);
    let was = a.balance;
    if a.created_ns == 0 {
        a.created_ns = now_ns();
    }
    a.balance = a.balance.saturating_add(amount);
    a.deposited = a.deposited.saturating_add(amount);
    save_account(p, was, &a);
    a
}

/// Take cycles from a principal's balance, refusing to overdraw.
pub fn debit(p: &Principal, amount: u64, what: &str) -> Result<(), String> {
    debit_account(p, account(p), amount, what)
}

/// `debit`, from the account as its caller just read it, for one that
/// read the balance to decide what to take.
fn debit_account(p: &Principal, mut a: Account, amount: u64, what: &str) -> Result<(), String> {
    let was = a.balance;
    if was < amount {
        return Err(format!(
            "insufficient balance for {what}: need {amount} cycles, have {was}"
        ));
    }
    a.balance -= amount;
    a.spent = a.spent.saturating_add(amount);
    save_account(p, was, &a);
    Ok(())
}

// --- repo metadata -------------------------------------------------------------

#[derive(CandidType, Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub enum Role {
    /// May push, mint and revoke tokens, and configure the site/deploys.
    Writer,
    /// May approve commits for deploy. Nothing else.
    Voter,
}

impl Role {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "writer" => Ok(Role::Writer),
            "voter" => Ok(Role::Voter),
            _ => Err(format!("role must be 'writer' or 'voter', got '{s}'")),
        }
    }
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Member {
    pub principal: Principal,
    pub role: Role,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct RepoMeta {
    /// Who pays. `None` for repos created before tenancy existed: those are
    /// operator repos and exempt from charges.
    pub owner: Option<Principal>,
    #[serde(default)]
    pub members: Vec<Member>,
    /// Bytes of pack data ingested by pushes to this repo: what rent is
    /// charged on. Objects are content-addressed and shared across repos, so
    /// this is attribution, not a measure of unique storage.
    #[serde(default)]
    pub storage_bytes: u64,
    /// When rent was last settled up to.
    #[serde(default)]
    pub rent_paid_to_ns: u64,
    /// Set when the owner could not cover rent. Pushes and deploys are
    /// refused until a deposit clears it; serving continues.
    #[serde(default)]
    pub delinquent: bool,
    /// Approvals a commit needs from voters before the deploy queue will run
    /// it. 0 means deploys run on push, as before.
    #[serde(default)]
    pub required_votes: u32,
    /// The user-owned canister this repo's IC deploys install into, once one
    /// has been created from the owner's balance (docs/TENANCY.md, phase 3).
    #[serde(default)]
    pub app_canister: Option<Principal>,
    #[serde(default)]
    pub created_ns: u64,
    /// Refuse pushes with a token that is not bound to an SSH key, so every
    /// push carries a certificate its key signed (signed_push.rs). Off by
    /// default.
    #[serde(default)]
    pub require_signed_push: bool,
    /// Governed (docs/GOVERNANCE.md, section 2): this canister is the app
    /// canister's only controller, so its code changes only by an approved
    /// commit's deploy, and the policy that approves is locked -- required
    /// votes stay above 0, and changing them, the voters, the owner or the
    /// deploy config is itself a vote (`propose_policy_change`). One-way.
    #[serde(default)]
    pub governed: bool,
    /// Policy changes with ballots on them and not yet applied, as records
    /// written before 2026-12 kept them. They are kept apart now
    /// (`pending_changes`), and the next write of them moves these out; a
    /// record is written without the field once it is empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proposals: Vec<PolicyChange>,
    /// The label the repo holds (`labels::repo_label`), as the git side
    /// reported it when the repo was created: what the name service
    /// announces it under. `None` for a repo that holds none: one whose
    /// name maps to no label, or to one an older repo holds.
    #[serde(default)]
    pub label: Option<String>,
    /// Who the repo is offered to (`transfer_repo`), until they take it
    /// (`accept_transfer`) or the offer is withdrawn (`cancel_transfer`).
    /// An offer changes nothing else: the owner owns and pays until then.
    #[serde(default)]
    pub pending_owner: Option<Principal>,
}

impl RepoMeta {
    /// A repo as it is created: `owner`'s (or no one's, as a repo from
    /// before tenancy), holding `label`, with nothing stored and rent
    /// settled up to `now`, and every rule at its default.
    pub fn new(owner: Option<Principal>, label: Option<String>, now: u64) -> RepoMeta {
        RepoMeta {
            owner,
            members: Vec::new(),
            storage_bytes: 0,
            rent_paid_to_ns: now,
            delinquent: false,
            required_votes: 0,
            app_canister: None,
            created_ns: now,
            require_signed_push: false,
            governed: false,
            proposals: Vec::new(),
            label,
            pending_owner: None,
        }
    }
}

pub fn meta(repo: &str) -> Option<RepoMeta> {
    crate::records::repo_meta_get(repo)
}

/// Save a repo's metadata, and mark the git side's mirrors the change
/// touches (mirrors.rs). The flow that made the change awaits
/// `mirrors::flush` next; a flow that cannot (post_upgrade) leaves the
/// marks to `mirrors::resume`.
fn save_meta(repo: &str, m: &RepoMeta) {
    save_meta_over(repo, meta(repo).as_ref(), m);
}

/// `save_meta`, over the record as stored: `prev`, which the caller read
/// in this message and nothing has written since.
fn save_meta_over(repo: &str, prev: Option<&RepoMeta>, m: &RepoMeta) {
    crate::records::repo_meta_set(repo, m);
    // A repo's label is its own from its first record on (`label_holder`).
    if let (None, Some(label)) = (prev, &m.label) {
        crate::kv::set_json(&label_key(label), &repo);
    }
    index_people_and_app(repo, prev, m);
    let (push, votes, approvers) = mirrored(m);
    let was = prev.map(mirrored);
    if was.as_ref().map(|w| &w.0) != Some(&push) {
        crate::mirrors::mark(repo, Mirror::PushPolicy);
        // A new payer: the git side may never have heard what they cover.
        let owner = |p: &crate::to_git::PushPolicy| p.payer.as_ref().map(|x| x.owner);
        if let Some(new) = owner(&push).filter(|o| was.as_ref().and_then(|w| owner(&w.0)) != Some(*o)) {
            crate::mirrors::mark_cover(&new);
        }
    }
    if was.as_ref().map(|w| (w.1, &w.2)) != Some((votes, &approvers)) {
        crate::mirrors::mark(repo, Mirror::Approved);
        note_approved_set(repo, m);
    }
}

/// Save a record that differs from the stored one only in what it counts:
/// the bytes stored and the rent clock. No mirror and no index reads
/// either, so `save_meta` would read the stored record back and build
/// what is mirrored of each to find them equal: this writes the record
/// and nothing else. A push's charge and the rent tick save this way.
fn save_counts(repo: &str, m: &RepoMeta) {
    debug_assert!(
        meta(repo).is_some_and(|was| mirrored(&was) == mirrored(m) && people(&was) == people(m) && was.app_canister == m.app_canister && was.label == m.label),
        "save_counts of {repo} with more than its counts changed"
    );
    crate::records::repo_meta_set(repo, m);
}

// --- the git side's mirrors (mirror.rs) -----------------------------------------

/// Who may push, as the git side checks it: the owner and the writers;
/// and who pays for it, as `charge_push` charges: nobody for an exempt
/// repo, else the owner, who is refused while the repo is behind on rent.
fn push_policy(m: &RepoMeta) -> crate::to_git::PushPolicy {
    crate::to_git::PushPolicy {
        writers: m
            .owner
            .iter()
            .copied()
            .chain(m.members.iter().filter(|x| x.role == Role::Writer).map(|x| x.principal))
            .collect(),
        require_signed_push: m.require_signed_push,
        payer: payer(m).map(|owner| crate::to_git::Payer {
            owner,
            delinquent: m.delinquent,
        }),
    }
}

/// Who pays for the repo's pushes: its owner, unless it is exempt.
fn payer(m: &RepoMeta) -> Option<Principal> {
    m.owner.filter(|_| !exempt(m))
}

/// Who pays for this repo's pushes, as its push policy names them.
pub fn payer_of(repo: &str) -> Option<Principal> {
    meta(repo).as_ref().and_then(payer)
}

/// Everyone who pays for some repo's pushes, each once.
pub fn payers() -> Vec<Principal> {
    let mut all: Vec<Principal> = crate::records::repo_meta_all::<RepoMeta>().iter().filter_map(|(_, m)| payer(m)).collect();
    all.sort();
    all.dedup();
    all
}

/// An operator was added or removed (`authorize`, `deauthorize`): the
/// repos they own are exempt from then on, or no longer, so their push
/// policies name a payer no longer, or again. The retry writes them.
pub fn operator_changed(p: &Principal) {
    for repo in repos_of(p) {
        if meta(&repo).is_some_and(|m| m.owner.as_ref() == Some(p)) {
            crate::mirrors::mark(&repo, Mirror::PushPolicy);
        }
    }
    crate::mirrors::mark_cover(p);
}

/// What in a repo's metadata the mirrors depend on: the push policy, and
/// the threshold and approvers that decide which commits are approved.
fn mirrored(m: &RepoMeta) -> (crate::to_git::PushPolicy, u32, Vec<Principal>) {
    let voters = m.members.iter().filter(|x| x.role == Role::Voter).map(|x| x.principal);
    (push_policy(m), m.required_votes, m.owner.iter().copied().chain(voters).collect())
}

/// The repo's commits that reach its threshold, by ballot key; `None` when
/// it requires no votes. The commits counted are the repo's list of them
/// (`counted`), which has an end, so this is as current as the ballots
/// and the policy and costs no more for a repo with a long past.
fn approved_keys(repo: &str, m: &RepoMeta) -> Option<Vec<String>> {
    if m.required_votes == 0 {
        return None;
    }
    let pol = policy(m);
    Some(counted(repo).into_iter().map(|c| c.key).filter(|key| key_reaches(repo, &pol, key)).collect())
}

/// Does the commit under this ballot key reach the threshold?
fn key_reaches(repo: &str, pol: &Policy, key: &str) -> bool {
    key_subject(key).is_some_and(|s| count_subject(repo, pol, &s).reached)
}

/// The ballot subject a commit's ballot key names.
fn key_subject(key: &str) -> Option<Subject> {
    key.strip_prefix("commit:")
        .and_then(|h| hex::decode(h).ok())
        .and_then(|h| <[u8; 32]>::try_from(h).ok())
        .map(|h| Subject::new("commit", h))
}

// --- the order a vote-gated repo deploys in -------------------------------------
//
// The git side names the commit each deploy job is for. Its own rule
// moves the served site forward only, along its line, and back only when
// the voters withdraw an approval (docs/TENANCY.md, "Votes"); a git
// canister that broke that rule could still name any approved commit,
// one approved long before the one the app runs included, and until
// 2026-12 this side would install it: approval was all it checked
// (audit item 7). So a vote-gated repo deploys its approved commits in
// the order they were approved, by this side's own record of the
// approved set, the commits the git side is sent (`approved_keys`): when
// each one entered it, and whether a deploy of it has started since. A
// commit approved before one that has deployed since does not deploy
// while that one stays approved. The voters' way back is the git side's
// fallback, as before: withdrawing the newer approval takes it out of
// the set. A commit that leaves the set and is approved again enters it
// anew.

/// A commit in a vote-gated repo's approved set: when it entered the set,
/// on this side's clock, and the commit, once a deploy of it has started.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Entered {
    at_ns: u64,
    deployed: Option<String>,
}

fn entered_key(repo: &str) -> String {
    format!("votes:entered:{repo}")
}

/// The repo's approved set as it entered, by ballot key; `None` for a
/// repo that requires no votes. A repo with none written (from before
/// the record, or gated since) starts from its ballots: each commit
/// entered when its ballots, in the order they were cast, reached the
/// threshold (`replayed_at`). The commits it last installed and last
/// deployed on its chain count as deployed, as its deploy history says
/// (`deploy::last_deployed`), which no refused job writes; the deploy
/// status would not do, since every refusal overwrites it, and a
/// refused job would leave the next one nothing deployed to be held to.
/// The record is written as soon as it is made, so it is fixed from then
/// on.
fn entered(repo: &str, m: &RepoMeta) -> Option<BTreeMap<String, Entered>> {
    if m.required_votes == 0 {
        return None;
    }
    if let Some(set) = crate::kv::get_json(&entered_key(repo)) {
        return Some(set);
    }
    let pol = policy(m);
    let deployed: Vec<(String, String)> = crate::deploy::last_deployed(repo)
        .into_iter()
        .filter_map(|c| Some((subject(&parse_oid(&c).ok()?).key(), c)))
        .collect();
    let set: BTreeMap<String, Entered> = approved_keys(repo, m)?
        .into_iter()
        .map(|key| {
            let at_ns = replayed_at(repo, &pol, &key);
            let deployed = deployed.iter().find(|(k, _)| *k == key).map(|(_, c)| c.clone());
            (key, Entered { at_ns, deployed })
        })
        .collect();
    crate::kv::set_json(&entered_key(repo), &set);
    Some(set)
}

/// A repo from before the record, for tests: forget it.
#[cfg(test)]
pub fn forget_entered(repo: &str) {
    crate::kv::remove(&entered_key(repo));
}

/// When the ballots under this key reached the threshold, counted in the
/// order they were cast: each approver's latest ballot, which is what the
/// store keeps, so a threshold lost and reached again by ballots since
/// replaced reads as reached at the first. 0 when they do not reach it.
fn replayed_at(repo: &str, pol: &Policy, key: &str) -> u64 {
    let Some(subj) = key_subject(key) else { return 0 };
    let mut ballots = VoteStore { repo }.load(&subj);
    ballots.sort_by_key(|a| a.at_ns);
    let mut at = None;
    for i in 1..=ballots.len() {
        let t = ic_multisig::tally_checked(pol, &subj, &Ballots::assume_checked(&subj, ballots[..i].to_vec()));
        at = if t.reached { at.or(Some(ballots[i - 1].at_ns)) } else { None };
    }
    at.unwrap_or(0)
}

/// The approved set may have changed: a ballot, or a change of the
/// threshold or the voters. A commit that entered it enters now; one that
/// left it leaves the record, its deploy too, so if it is approved again
/// it enters anew.
fn note_approved_set(repo: &str, m: &RepoMeta) {
    let (Some(was), Some(keys)) = (entered(repo, m), approved_keys(repo, m)) else {
        crate::kv::remove(&entered_key(repo));
        return;
    };
    let now = now_ns();
    let set: BTreeMap<String, Entered> = keys
        .into_iter()
        .map(|key| {
            let e = was.get(&key).cloned().unwrap_or(Entered { at_ns: now, deployed: None });
            (key, e)
        })
        .collect();
    crate::kv::set_json(&entered_key(repo), &set);
}

/// May a deploy of this commit start, as far as its order goes? Always
/// for a repo that requires no votes. For one that does, the commit must
/// be in the approved set, and approved no earlier than every commit in
/// it a deploy has started for. The caller has checked that it is
/// approved (`approved`).
pub fn deploy_in_order(repo: &str, commit_hex: &str) -> Result<(), String> {
    let Some(set) = meta(repo).and_then(|m| entered(repo, &m)) else { return Ok(()) };
    let oid = parse_oid(commit_hex)?;
    let Some(this) = set.get(&subject(&oid).key()) else {
        return Err(format!(
            "refused: the ballots on {commit_hex} reach the threshold, but it is not among the approved commits this side counts, \
             which are what the git side is sent and all a vote-gated repo deploys; a ballot on it counts it again"
        ));
    };
    let newest = set
        .values()
        .filter_map(|e| Some((e.at_ns, e.deployed.as_ref()?)))
        .max();
    match newest {
        Some((at, newer)) if at > this.at_ns => Err(format!(
            "refused: {commit_hex} was approved before {newer}, which has deployed since and is still approved, \
             and a vote-gated repo deploys its approved commits in the order they were approved; \
             withdrawing the approval of {newer} lets it deploy, and so does approving {commit_hex} again once it has left the approved set"
        )),
        _ => Ok(()),
    }
}

/// A deploy of the commit has started. In a vote-gated repo's approved
/// set it counts as deployed from now on, so a commit approved before it
/// no longer deploys while it stays approved (`deploy_in_order`).
pub fn deploy_started(repo: &str, commit_hex: &str) {
    let Some(mut set) = meta(repo).and_then(|m| entered(repo, &m)) else { return };
    let Ok(oid) = parse_oid(commit_hex) else { return };
    if let Some(e) = set.get_mut(&subject(&oid).key()) {
        e.deployed = Some(commit_hex.to_string());
        crate::kv::set_json(&entered_key(repo), &set);
    }
}

/// A ballot was cast on the commit under `key`, and its ballots now
/// reach the threshold or do not: it enters the approved set, stays in it
/// as it entered, or leaves it. No other commit's standing moves by a
/// ballot, so none is counted again; until 2026-12 each ballot read and
/// tallied the ballots of every counted commit, up to two hundred lists.
/// `cut`: the list of counted commits was cut to make room (`count_in`
/// with standings), and a commit cut from it leaves the set, so the set
/// is counted whole.
fn note_ballot(repo: &str, m: &RepoMeta, key: &str, reached: bool, cut: bool) {
    if cut {
        return note_approved_set(repo, m);
    }
    // A repo with no record yet has one made from its ballots, this one
    // among them.
    let Some(mut set) = entered(repo, m) else {
        crate::kv::remove(&entered_key(repo));
        return;
    };
    let was = set.contains_key(key);
    match reached {
        true if !was => {
            set.insert(key.to_string(), Entered { at_ns: now_ns(), deployed: None });
        }
        false if was => {
            set.remove(key);
        }
        _ => return,
    }
    crate::kv::set_json(&entered_key(repo), &set);
}

// --- the commits whose ballots are counted ----------------------------------------
//
// Ballots are kept for as long as the repo is: who approved what is the
// record (but `kept_ballots`). What they are counted for is the approved
// set, which a ballot moves its own commit in (`note_ballot`) and every
// change of threshold or voters counts again, and which is sent whole. Until 2026-11 that was over every commit the repo had ever taken
// a ballot on, so the work of one ballot grew with the repo's whole past,
// and past some size would not fit in a message.
//
// So a repo has a list of the commits it counts, by ballot key, and the
// list has an end. A ballot puts its commit at the front. When the list is
// full and a ballot comes on a commit not in it, the git side, which has
// the history, says where each commit stands (`GitSide::standings`), and
// the list keeps:
//
// - the approved commits on the deploy branch, the `COUNTED_APPROVED`
//   nearest what is served, in the order a withdrawn approval falls back
//   in (the served commit first), or nearest the tip;
// - of every other commit (one still being voted on, one on another
//   branch), the `COUNTED_OTHER` with the newest ballots.
//
// A commit no ref reaches any more leaves it. Leaving the list is not
// leaving the record: `votes` still shows the ballots, and the next
// ballot on the commit counts them all again.

/// How many approved commits on the deploy branch stay counted: how far
/// back a withdrawn approval can fall.
pub const COUNTED_APPROVED: usize = 100;
/// How many other commits with ballots stay counted.
pub const COUNTED_OTHER: usize = 100;

/// A commit on the list: its ballot key, and when its last ballot came.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Counted {
    key: String,
    at_ns: u64,
}

fn counted_key(repo: &str) -> String {
    format!("votes:counted:{repo}")
}

/// The repo's counted commits, newest ballot first. A repo from before
/// the list has none written: its list is every commit with a ballot,
/// read once more as it always was, cut to the newest that fit, and
/// written by the repo's next ballot.
fn counted(repo: &str) -> Vec<Counted> {
    if let Some(list) = crate::kv::get_json(&counted_key(repo)) {
        return list;
    }
    let mut all: Vec<Counted> = crate::records::vote_subject_keys(repo, "commit:")
        .into_iter()
        .map(|key| {
            let ballots: Vec<Approval> = crate::records::votes_get(repo, &key).unwrap_or_default();
            Counted { at_ns: ballots.iter().map(|a| a.at_ns).max().unwrap_or(0), key }
        })
        .collect();
    all.sort_by(|a, b| b.at_ns.cmp(&a.at_ns));
    all.truncate(COUNTED_APPROVED + COUNTED_OTHER);
    all
}

/// Would a ballot on this commit find the list full: is it not on it, with
/// no room left? Then the git side is asked where every commit stands
/// before the ballot is cast, and `count_in` makes room by the answer.
fn counted_full(list: &[Counted], key: &str) -> bool {
    list.len() >= COUNTED_APPROVED + COUNTED_OTHER && !list.iter().any(|c| c.key == key)
}

/// A ballot was cast on the commit: it goes to the front of the list.
/// With `standings` (the list was full), the list is cut to what it
/// keeps, counted under the policy as it is now. A commit the git side
/// was not asked about (a ballot cast while it answered) stays, as one
/// of the others.
fn count_in(repo: &str, m: &RepoMeta, key: &str, at_ns: u64, standings: Option<&BTreeMap<String, Standing>>) {
    let mut list = counted(repo);
    list.retain(|c| c.key != key);
    list.insert(0, Counted { key: key.to_string(), at_ns });
    if let Some(standings) = standings {
        let pol = policy(m);
        let (mut approved, mut other) = (Vec::new(), Vec::new());
        for c in list {
            match standings.get(&c.key) {
                Some(Standing::Gone) => {}
                Some(Standing::Deploy(depth)) if key_reaches(repo, &pol, &c.key) => approved.push((*depth, c)),
                _ => other.push(c),
            }
        }
        approved.sort_by_key(|(depth, _)| *depth);
        approved.truncate(COUNTED_APPROVED);
        other.sort_by(|a, b| b.at_ns.cmp(&a.at_ns));
        other.truncate(COUNTED_OTHER);
        list = approved.into_iter().map(|(_, c)| c).chain(other).collect();
        list.sort_by(|a, b| b.at_ns.cmp(&a.at_ns));
    }
    crate::kv::set_json(&counted_key(repo), &list);
}

/// The repo's push policy as the git side mirrors it; `None` for a repo
/// this side has no record of.
pub fn push_policy_of(repo: &str) -> Option<crate::to_git::PushPolicy> {
    meta(repo).map(|m| push_policy(&m))
}

/// The repo's approved commits as the git side mirrors them (`None` inside
/// when it requires no votes); `None` for a repo this side has no record
/// of.
///
/// Read off the record of the set (`entered`), which every change of it
/// writes: a ballot (`note_ballot`), and a change of the threshold or the
/// voters (`note_approved_set`). So what the git side is sent is what a
/// deploy is held to (`deploy_in_order`), one record. Until 2026-12 the
/// set was counted again here from every counted commit's ballots, a
/// second time in the message of each ballot.
pub fn approved_of(repo: &str) -> Option<Option<Vec<String>>> {
    meta(repo).map(|m| entered(repo, &m).map(|set| set.into_keys().collect()))
}

/// Does the repo exist? Every repo has metadata: the authority creates
/// them all (`create_repo`), and a one-time upgrade path gave the ones
/// created before tenancy an ownerless record.
pub fn repo_exists(repo: &str) -> bool {
    meta(repo).is_some()
}

/// Metadata for an existing repo.
fn existing(repo: &str) -> Result<RepoMeta, String> {
    meta(repo).ok_or_else(|| format!("no such repo: {repo}"))
}

/// A repo on the git side and the authority's record of it, as one
/// created before tenancy has: ownerless, exempt from charges, and only
/// operators may push to it. For tests, which otherwise create repos on the
/// git side alone.
#[cfg(any(test, feature = "testing"))]
pub fn test_repo(name: &str) {
    let label = ic_git_git::store::check_new_repo(name).ok();
    ic_git_git::store::create_repo(name).unwrap();
    save_meta(name, &RepoMeta { created_ns: 0, ..RepoMeta::new(None, label, now_ns()) });
    // Its mirrors, as create_repo's flush leaves them.
    futures::executor::block_on(crate::mirrors::flush(name));
}

/// The one operator rule: controllers and the admin allowlist, and never
/// this canister itself. The `is_admin` guard applies it to the caller, the
/// push-token checks to a token's minter, and `exempt` to a repo's owner.
/// The self exclusion is deliberate: code this canister runs on its own
/// behalf (timers, its own calls) is not an operator, even if its principal
/// were put on the allowlist.
///
/// Both halves are read live, so a repo's exemption follows its owner:
/// removing a controller or an allowlist entry makes its repos pay from the
/// next charge on.
pub fn is_operator(p: &Principal) -> bool {
    !is_self(p) && (is_controller(p) || auth::is_principal_authorized(*p).unwrap_or(false))
}

#[cfg(any(test, feature = "testing"))]
thread_local! {
    static TEST_CONTROLLERS: std::cell::RefCell<Vec<Principal>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(any(test, feature = "testing"))]
pub fn set_test_controller(p: Principal, on: bool) {
    TEST_CONTROLLERS.with(|c| {
        let mut c = c.borrow_mut();
        c.retain(|x| x != &p);
        if on {
            c.push(p);
        }
    });
}

fn is_controller(p: &Principal) -> bool {
    #[cfg(any(test, feature = "testing"))]
    {
        TEST_CONTROLLERS.with(|c| c.borrow().contains(p))
    }
    #[cfg(not(any(test, feature = "testing")))]
    {
        ic_cdk::api::is_controller(p)
    }
}

fn is_self(p: &Principal) -> bool {
    #[cfg(any(test, feature = "testing"))]
    {
        let _ = p;
        false
    }
    #[cfg(not(any(test, feature = "testing")))]
    {
        *p == ic_cdk::api::canister_self()
    }
}

/// A repo whose owner pays nothing: ownerless (legacy) or operator-owned.
fn exempt(m: &RepoMeta) -> bool {
    match &m.owner {
        None => true,
        Some(o) => is_operator(o),
    }
}

pub fn is_exempt(repo: &str) -> bool {
    existing(repo).map(|m| exempt(&m)).unwrap_or(false)
}

/// Return cycles taken by `debit` for an action that then failed. Unlike
/// `credit`, this does not count as a deposit.
pub fn refund(p: &Principal, amount: u64) {
    let mut a = account(p);
    let was = a.balance;
    a.balance = a.balance.saturating_add(amount);
    a.spent = a.spent.saturating_sub(amount);
    save_account(p, was, &a);
}

// --- permissions -----------------------------------------------------------------

pub fn is_owner(m: &RepoMeta, p: &Principal) -> bool {
    m.owner.as_ref() == Some(p)
}

fn has_role(m: &RepoMeta, p: &Principal, role: Role) -> bool {
    m.members.iter().any(|x| &x.principal == p && x.role == role)
}

/// Owner, or an operator: may change members, config, and deploy settings.
pub fn can_admin(repo: &str, p: &Principal, operator: bool) -> Result<RepoMeta, String> {
    let m = existing(repo)?;
    if operator || is_owner(&m, p) {
        Ok(m)
    } else {
        Err(format!("{p} does not own repo {repo}"))
    }
}

/// Has `who` a part in `repo`: its owner, a member of it, or the one it
/// is offered to? Every call a tenant makes on a repo asks for one of
/// them, so the ingress filter (ingress.rs) takes such a call from no one
/// else.
pub fn has_part(repo: &str, who: &Principal) -> bool {
    meta(repo).is_some_and(|m| m.owner == Some(*who) || m.pending_owner == Some(*who) || m.members.iter().any(|x| x.principal == *who))
}

/// Could `who`, who is no operator, create `name` as far as their account
/// goes: it covers the fee, or the name is theirs already, reserved by a
/// creation that is waiting (`create_repo` finishes that one unpaid).
pub fn could_create(name: &str, who: &Principal) -> bool {
    balance(who) >= pricing().create_repo || reservation(name).is_some_and(|r| r.owner == *who)
}

/// Owner or voter: may cast a ballot. Decided by the vote policy itself, so
/// whoever passes here is exactly an approver `record` accepts.
pub fn can_vote(repo: &str, p: &Principal) -> Result<RepoMeta, String> {
    let m = existing(repo)?;
    if policy(&m).is_approver(&Approver::from(*p)) {
        Ok(m)
    } else {
        Err(format!("{p} is not a voter on repo {repo}"))
    }
}

// --- repo lifecycle ------------------------------------------------------------

/// A repo name taken at this side while the git side is asked to create
/// it: who holds it, the fee they paid, and the label the name maps to,
/// so a refusal can be refunded and a lost answer settled by asking
/// again. From before audit item 7 the label is the one the git side
/// gave, which was the same.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct Reservation {
    owner: Principal,
    fee: u64,
    label: String,
}

const RESERVED: &str = "tenancy:reserved:";

fn reservation_key(name: &str) -> String {
    format!("{RESERVED}{name}")
}

/// The repo, or the name reserved for one, that holds `label` at this
/// side.
fn label_holder(label: &str) -> Option<String> {
    index_labels_once();
    let repo: Option<String> = crate::kv::get_json(&label_key(label));
    repo.or_else(|| {
        crate::kv::keys_with_prefix(RESERVED)
            .into_iter()
            .filter_map(|k| Some((k[RESERVED.len()..].to_string(), crate::kv::get_json::<Reservation>(&k)?)))
            .find(|(_, r)| r.label == label)
            .map(|(name, _)| name)
    })
}

/// The repo that holds each label, under this prefix and the label:
/// written with a repo's first record (`save_meta`), and never removed,
/// as a repo never is. Until 2026-12 every `create_repo` decoded every
/// repo's record to look for the label, for a flat fee.
const LABELS: &str = "tenancy:label:";
/// Set once the repos made before the index are in it.
const LABELS_INDEXED: &str = "tenancy:labels-indexed";

fn label_key(label: &str) -> String {
    format!("{LABELS}{label}")
}

/// Index the labels of the repos made before the index, in the first
/// call that asks for one: the one walk of every repo it replaces.
fn index_labels_once() {
    if crate::kv::get_json::<bool>(LABELS_INDEXED).is_some() {
        return;
    }
    for (name, m) in crate::records::repo_meta_all::<RepoMeta>() {
        if let Some(label) = m.label {
            crate::kv::set_json(&label_key(&label), &name);
        }
    }
    crate::kv::set_json(LABELS_INDEXED, &true);
}

/// Two more indexes of the repos' records, kept as each is saved
/// (`save_meta`): the repos a principal owns or is a member of
/// (`tenancy:of:<principal>:<repo>`), and the repo an app canister is
/// (`tenancy:app:<canister>`). Until 2026-12 `my_repos`, the check before
/// every install into a canister that is not the repo's own
/// (`may_install`) and a change of operators each decoded every repo's
/// record, in one message: a query that stops answering, and an install
/// that stops fitting, at some number of repos nothing bounds. A repo's
/// record is never removed, so neither is a repo from its people's
/// entries except as they leave it.
const PEOPLE: &str = "tenancy:of:";
const APPS: &str = "tenancy:app:";
/// Set once the repos made before these indexes are in them.
const PEOPLE_INDEXED: &str = "tenancy:people-apps-indexed";

fn person_key(who: &Principal, repo: &str) -> String {
    format!("{PEOPLE}{who}:{repo}")
}

fn app_key(canister: &Principal) -> String {
    format!("{APPS}{canister}")
}

/// The principals a repo is listed under: its owner and its members.
fn people(m: &RepoMeta) -> BTreeSet<Principal> {
    m.owner.iter().copied().chain(m.members.iter().map(|x| x.principal)).collect()
}

/// A record of `repo` is saved, `prev` the one before it: the indexes
/// follow what changed.
fn index_people_and_app(repo: &str, prev: Option<&RepoMeta>, m: &RepoMeta) {
    let (was, now) = (prev.map(people).unwrap_or_default(), people(m));
    for gone in was.difference(&now) {
        crate::kv::remove(&person_key(gone, repo));
    }
    for new in now.difference(&was) {
        crate::kv::set_json(&person_key(new, repo), &true);
    }
    let was_app = prev.and_then(|p| p.app_canister);
    if was_app != m.app_canister {
        if let Some(old) = was_app.filter(|old| crate::kv::get_json::<String>(&app_key(old)).as_deref() == Some(repo)) {
            crate::kv::remove(&app_key(&old));
        }
        if let Some(app) = m.app_canister {
            crate::kv::set_json(&app_key(&app), &repo);
        }
    }
}

/// Index the repos made before the indexes: the one walk of every repo
/// they replace. Made in the upgrade that brings them (the canister's
/// post_upgrade) and by an update that reads one, never left to a query,
/// whose writes are not kept: `repos_of`, which queries call, walks the
/// records itself until this has run.
pub fn index_people_once() {
    if crate::kv::get_json::<bool>(PEOPLE_INDEXED).is_some() {
        return;
    }
    for (name, m) in crate::records::repo_meta_all::<RepoMeta>() {
        index_people_and_app(&name, None, &m);
    }
    crate::kv::set_json(PEOPLE_INDEXED, &true);
}

/// The repo whose app canister `canister` is, by the index.
fn app_holder(canister: &Principal) -> Option<String> {
    index_people_once();
    crate::kv::get_json(&app_key(canister))
}

fn reservation(name: &str) -> Option<Reservation> {
    crate::kv::get_json(&reservation_key(name))
}

/// How often one call asks the git side to create a reserved name before
/// leaving the reservation to a later call.
const CREATE_ASKS: u32 = 3;

/// Create a repo owned by `who`. Non-operators pay the creation fee, which is
/// also what "a positive balance" means in practice: an account that cannot
/// cover it cannot create.
///
/// The git side is asked twice: whether the name can be created, then to
/// create it. Between the two this side reserves the name and takes the
/// fee, so a second creation of the name is refused while the first waits,
/// and the fee is accounted for whatever the git side answers: a refusal
/// refunds it and releases the name; an answer that does not come is asked
/// for again, since the name is reserved and nothing else can have taken
/// it (the git side's `create_repo` is idempotent); and if it still does
/// not come, the owner keeps the reservation and the fee, and a later
/// `create_repo` of the name by them finishes it without paying again.
pub async fn create_repo(name: &str, who: &Principal, operator: bool) -> Result<(), String> {
    if *who == Principal::anonymous() {
        return Err("sign in first: the anonymous principal cannot own a repo".into());
    }
    if let Some(r) = reservation(name) {
        if r.owner != *who {
            return Err(format!("repo name '{name}' is reserved: a creation of it is waiting for the git side"));
        }
        return settle(name).await;
    }
    if repo_exists(name) {
        return Err(format!("repo '{name}' already exists"));
    }
    // The fee before anything costs this canister: the git side's answer
    // and the walk of every repo's label below. The ingress filter refuses
    // a caller who could not pay, but a canister's call does not pass
    // through it, and until 2026-12 such a caller had both for nothing.
    // Taken only once the git side has answered (`debit` there checks
    // again: the balance may have moved meanwhile).
    let fee = if operator { 0 } else { pricing().create_repo };
    if fee > balance(who) {
        return Err(format!(
            "insufficient balance for create_repo: need {fee} cycles, have {}",
            balance(who)
        ));
    }
    // Every refusal the git side can make, before the fee is taken: an
    // update that returns Err keeps its state changes, so a debit followed
    // by a refused name would keep the fee.
    let given = match crate::to_git::check_new_repo(name).await {
        Ok(Ok(label)) => label,
        Ok(Err(e)) => return Err(e),
        Err(f) => {
            return Err(format!(
                "the git side did not say whether '{name}' can be created ({f}); nothing was charged, try again"
            ))
        }
    };
    // The label is the one the name maps to, made here, and the repo
    // takes it only if no repo here holds it (below; audit item 7): the
    // name service announces the repo under it, and one the git side gave
    // could be another repo's.
    let label = ic_git_types::labels::repo_label(name)?;
    if given != label {
        return Err(format!(
            "the git side gave '{name}' the label '{given}', not '{label}', the one the name maps to; nothing was charged"
        ));
    }
    // Another creation of the name may have got this far while the git
    // side answered.
    if reservation(name).is_some() || repo_exists(name) {
        return Err(format!("repo name '{name}' was taken while the git side answered"));
    }
    if let Some(holder) = label_holder(&label) {
        return Err(format!(
            "repo name '{name}' maps to the label '{label}', which repo '{holder}' already holds"
        ));
    }
    if fee > 0 {
        debit(who, fee, "create_repo")?;
    }
    let r = Reservation {
        owner: *who,
        fee,
        label,
    };
    crate::kv::set_json(&reservation_key(name), &r);
    settle(name).await
}

/// Ask the git side to create a reserved name, and settle the reservation
/// by its answer. The owner may call `create_repo` again while an earlier
/// call waits, so the reservation is read again after each answer and
/// settled only if it is still there: the first answer back settles it,
/// and a later one finds it settled, with the repo recorded (Ok) or the
/// fee refunded (Err).
async fn settle(name: &str) -> Result<(), String> {
    let mut failure = None;
    for _ in 0..CREATE_ASKS {
        let reply = crate::to_git::create_repo(name).await;
        let Some(r) = reservation(name) else {
            return if repo_exists(name) {
                Ok(())
            } else {
                Err(format!("the creation of '{name}' was settled meanwhile: it was refused and refunded"))
            };
        };
        match reply {
            Ok(Ok(())) => {
                crate::kv::remove(&reservation_key(name));
                save_meta(name, &RepoMeta::new(Some(r.owner), Some(r.label), now_ns()));
                crate::mirrors::flush(name).await;
                return Ok(());
            }
            Ok(Err(e)) => {
                crate::kv::remove(&reservation_key(name));
                if r.fee > 0 {
                    refund(&r.owner, r.fee);
                }
                return Err(e);
            }
            Err(f) => failure = Some(f),
        }
    }
    let f = failure.expect("asked at least once");
    let owner = reservation(name).map(|r| r.owner.to_text()).unwrap_or_default();
    Err(format!(
        "the git side did not answer the creation of '{name}' ({f}); the name and the fee are kept for {owner}: \
         call create_repo again to finish"
    ))
}

/// On a governed repo, a change to who approves or what deploys is a vote,
/// not an owner's call: the owner-only mutators refuse it and point at the
/// one path that takes it. `variant` names the PolicyChange arm when the
/// caller has one to point at.
pub fn locked(m: &RepoMeta, what: &str, variant: Option<&str>) -> Result<(), String> {
    if m.governed {
        let arm = variant.map(|v| format!(" ({v})")).unwrap_or_default();
        return Err(format!(
            "repo is governed: {what} is a policy change, which the voters decide; \
             cast it with propose_policy_change{arm}"
        ));
    }
    Ok(())
}

pub async fn add_member(
    repo: &str,
    who: &Principal,
    operator: bool,
    target: Principal,
    role: Role,
) -> Result<Vec<Member>, String> {
    let mut m = can_admin(repo, who, operator)?;
    // Writers do not approve, so a governed repo's owner still manages them;
    // a voter row, added or replaced, is the policy.
    if role == Role::Voter || has_role(&m, &target, Role::Voter) {
        locked(&m, "changing the voters", Some("AddVoter, RemoveVoter"))?;
    }
    add_member_in(&mut m, target, role)?;
    save_meta(repo, &m);
    crate::mirrors::flush(repo).await;
    Ok(m.members)
}

/// How many writers, and how many voters, a repo may have besides its
/// owner: each role its own places. The list is part of the repo's
/// metadata, read on every call that touches the repo and by the rent tick
/// for every repo, and sent to the git side whole; adding a member costs
/// nothing. The voters' places also bound the pending policy changes,
/// which are `MAX_HELD_PROPOSALS` for each approver. A member moves to a
/// role that has a place. Until 2026-11 there was no limit; until 2026-12
/// one limit held both roles, and the owner, who manages writers alone
/// even on a governed repo, could fill it with writers and keep the
/// voters from adding a voter.
pub const MAX_MEMBERS: usize = 32;

fn add_member_in(m: &mut RepoMeta, target: Principal, role: Role) -> Result<(), String> {
    if target == Principal::anonymous() {
        return Err("the anonymous principal cannot be a member".into());
    }
    if is_owner(m, &target) {
        return Err("the owner already has every role".into());
    }
    if m.members.iter().filter(|x| x.principal != target && x.role == role).count() >= MAX_MEMBERS {
        let roles = match role {
            Role::Writer => "writers",
            Role::Voter => "voters",
        };
        return Err(format!("a repo has at most {MAX_MEMBERS} {roles}; remove one first"));
    }
    let was_voter = has_role(m, &target, Role::Voter);
    m.members.retain(|x| x.principal != target);
    m.members.push(Member {
        principal: target,
        role,
    });
    // A voter made a writer is one approver fewer, as a voter removed is
    // (`remove_member_in`): the threshold must still be within reach.
    // Until 2026-11 this path did not look, and a repo could be left
    // requiring more votes than it had approvers, where `record` refuses
    // every ballot and nothing deploys again.
    if was_voter && role != Role::Voter {
        check_policy(m)?;
    }
    Ok(())
}

pub async fn remove_member(
    repo: &str,
    who: &Principal,
    operator: bool,
    target: Principal,
) -> Result<Vec<Member>, String> {
    let mut m = can_admin(repo, who, operator)?;
    if has_role(&m, &target, Role::Voter) {
        locked(&m, "removing a voter", Some("RemoveVoter"))?;
    }
    remove_member_in(&mut m, repo, target)?;
    save_meta(repo, &m);
    crate::mirrors::flush(repo).await;
    Ok(m.members)
}

fn remove_member_in(m: &mut RepoMeta, repo: &str, target: Principal) -> Result<(), String> {
    let before = m.members.len();
    m.members.retain(|x| x.principal != target);
    if m.members.len() == before {
        return Err(format!("{target} is not a member of {repo}"));
    }
    check_policy(m)
}

/// Offer a repo to a new owner. Nothing moves until they take it
/// (`accept_transfer`): owning a repo is paying for it, and holding what
/// its deploys and its members do, and nobody is given either unasked.
/// Without that, a repo handed to a funded stranger billed them its rent,
/// one handed to an operator went exempt with its writers still on it,
/// and one handed to anyone deployed into the canisters they control
/// (`may_install`). A new offer replaces the last one. Naming the owner
/// withdraws the offer. A caller who names themself has agreed by
/// calling: an operator taking a repo over takes it at once.
pub async fn transfer_repo(
    repo: &str,
    who: &Principal,
    operator: bool,
    new_owner: Principal,
) -> Result<(), String> {
    let mut m = can_admin(repo, who, operator)?;
    locked(&m, "transferring the repo", Some("Transfer"))?;
    let before = m.owner;
    if new_owner == *who {
        transfer_in(&mut m, new_owner)?;
        drop_pending_transfers(&mut m, repo);
    } else {
        offer_in(&mut m, new_owner)?;
    }
    save_meta(repo, &m);
    if m.owner != before {
        owe_app_handover(repo, &m);
    }
    crate::mirrors::flush(repo).await;
    Ok(())
}

/// Record the offer, if the transfer could apply as the repo stands, so
/// that nobody is offered (or votes on) one that could not.
fn offer_in(m: &mut RepoMeta, new_owner: Principal) -> Result<(), String> {
    if m.owner == Some(new_owner) {
        m.pending_owner = None;
        return Ok(());
    }
    transfer_in(&mut m.clone(), new_owner)?;
    m.pending_owner = Some(new_owner);
    Ok(())
}

/// Take a repo that was offered to the caller: they own it and pay for it
/// from here. The policy is checked again, since it may have moved since
/// the offer was made.
pub async fn accept_transfer(repo: &str, who: &Principal) -> Result<(), String> {
    let mut m = existing(repo)?;
    if m.pending_owner != Some(*who) {
        // Taken already, and its app canister's controllers not yet
        // changed: the caller (the endpoint) tries that again.
        if is_owner(&m, who) && app_handover_owed(repo).is_some() {
            return Ok(());
        }
        return Err(format!("{repo} is not offered to {who}"));
    }
    transfer_in(&mut m, *who)?;
    drop_pending_transfers(&mut m, repo);
    save_meta(repo, &m);
    owe_app_handover(repo, &m);
    crate::mirrors::flush(repo).await;
    Ok(())
}

/// The owner has changed: every pending Transfer goes, ballots and all.
/// They were cast under the last owner, and one of them may be the new
/// owner's own, cast as a voter: left standing it would read as the
/// owner's approval (`awaits_owner`) of an offer they never made as owner,
/// and the next ballot on it would offer the repo on.
fn drop_pending_transfers(m: &mut RepoMeta, repo: &str) {
    let mut list = pending_changes(repo, m);
    list.retain(|c| {
        let transfer = matches!(c, PolicyChange::Transfer { .. });
        if transfer {
            VoteStore { repo }.save(&c.subject(), Vec::new());
        }
        !transfer
    });
    save_pending(repo, m, &list);
}

/// Withdraw a repo's offer: whoever it was made to may always decline it;
/// the owner (or an operator) may take it back, except on a governed repo,
/// where the offer was made by a vote and is withdrawn by one, a Transfer
/// naming the owner.
pub async fn cancel_transfer(repo: &str, who: &Principal, operator: bool) -> Result<(), String> {
    let mut m = existing(repo)?;
    let Some(offered) = m.pending_owner else {
        return Err(format!("{repo} is not offered to anyone"));
    };
    if offered != *who {
        can_admin(repo, who, operator)?;
        locked(&m, "withdrawing the offer of the repo", Some("Transfer, naming the owner"))?;
    }
    m.pending_owner = None;
    save_meta(repo, &m);
    Ok(())
}

fn transfer_in(m: &mut RepoMeta, new_owner: Principal) -> Result<(), String> {
    if new_owner == Principal::anonymous() {
        return Err("cannot transfer to the anonymous principal".into());
    }
    m.owner = Some(new_owner);
    m.pending_owner = None;
    m.members.retain(|x| x.principal != new_owner);
    check_policy(m)
}

/// Approvals a commit needs before it deploys. A `k` above the owner plus
/// voters is refused: a threshold nobody could reach is a configuration
/// error, not a strict policy, and `vote` would refuse every ballot under it.
pub async fn set_required_votes(repo: &str, who: &Principal, operator: bool, k: u32) -> Result<(), String> {
    let mut m = can_admin(repo, who, operator)?;
    locked(&m, "changing the required votes", Some("RequiredVotes"))?;
    set_required_votes_in(&mut m, k)?;
    save_meta(repo, &m);
    crate::mirrors::flush(repo).await;
    Ok(())
}

fn set_required_votes_in(m: &mut RepoMeta, k: u32) -> Result<(), String> {
    if m.governed && k == 0 {
        return Err("a governed repo keeps at least one required vote: with 0 a push would deploy unapproved".into());
    }
    m.required_votes = k;
    check_policy(m)
}

// --- governance ------------------------------------------------------------------
//
// docs/GOVERNANCE.md, section 2. `govern` is the one-way step (apps.rs makes
// the controller change; this records it); from then on the mutators above
// are locked and every change to the policy, or to what the deploy installs,
// goes through `propose_policy_change`: a ballot on the change itself, under
// the same K-of-N rule and the same objection rule as a commit, applied the
// moment it is reached.

/// A change to a governed repo's policy, or to what its deploy installs.
/// Serialized canonically (serde_json, field order fixed) to make the vote
/// subject: the same change proposed twice is one subject, so approvals
/// accumulate on it.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum PolicyChange {
    RequiredVotes { k: u32 },
    AddVoter { principal: Principal },
    RemoveVoter { principal: Principal },
    Transfer { new_owner: Principal },
    /// The wasm deploy's target canister and source path (set_wasm_deploy).
    WasmDeploy { target: String, source_path: String },
    /// The install mode, "upgrade" or "reinstall" (set_deploy_mode).
    DeployMode { mode: String },
    /// The EVM deploy's source path and gas limit (set_evm_deploy). Last,
    /// as the arm added last (2026-11): until then a governed repo's owner
    /// set this alone, the one part of what its pushes deploy that was
    /// not a vote.
    EvmDeploy { source_path: String, gas_limit: u64 },
    /// The directory (or file) of the served commit the site is served
    /// from (set_site). Added 2026-12: until then a governed repo's owner
    /// set it alone, and could serve any page of an approved tree -- one
    /// the voters approved as a test fixture, say -- as the site.
    SiteRoot { root: String },
}

impl PolicyChange {
    /// The change in a sentence fragment, for the feed. The wallet's consent
    /// message (consent.rs) has its own, shortened for a signer's screen.
    pub fn describe(&self) -> String {
        match self {
            PolicyChange::RequiredVotes { k } => format!("require {k} vote{} per commit", if *k == 1 { "" } else { "s" }),
            PolicyChange::AddVoter { principal } => format!("add {principal} as a voter"),
            PolicyChange::RemoveVoter { principal } => format!("remove voter {principal}"),
            PolicyChange::Transfer { new_owner } => format!("offer the repo to {new_owner}"),
            PolicyChange::WasmDeploy { target, source_path } => format!("deploy {source_path} to canister {target}"),
            PolicyChange::DeployMode { mode } => format!("set the install mode to {mode}"),
            PolicyChange::EvmDeploy { source_path, gas_limit } => format!("deploy {source_path} to the EVM chain with a gas limit of {gas_limit}"),
            PolicyChange::SiteRoot { root } if root.trim_matches('/').is_empty() => "serve the site from the repo's root".to_string(),
            PolicyChange::SiteRoot { root } => format!("serve the site from {root}"),
        }
    }

    fn subject(&self) -> Subject {
        let canonical = serde_json::to_vec(self).expect("a PolicyChange serializes");
        Subject::of_bytes("policy", &canonical)
    }

    /// Why this change could not apply to `m` now, if it could not. Checked
    /// when proposed, so nobody votes on an impossible change, and again
    /// when applied, since the policy may have moved under it.
    fn check(&self, m: &RepoMeta, repo: &str) -> Result<(), String> {
        let mut trial = m.clone();
        self.apply_to(&mut trial, repo)
    }

    /// Apply to the metadata (the deploy config is applied by the caller,
    /// which owns that module; here it is only checked to be applicable, so
    /// the caller's apply cannot fail after the ballots are cleared). Fails
    /// without saving anything.
    fn apply_to(&self, m: &mut RepoMeta, repo: &str) -> Result<(), String> {
        match self {
            PolicyChange::RequiredVotes { k } => set_required_votes_in(m, *k),
            PolicyChange::AddVoter { principal } => add_member_in(m, *principal, Role::Voter),
            PolicyChange::RemoveVoter { principal } => {
                if !has_role(m, principal, Role::Voter) {
                    return Err(format!("{principal} is not a voter on {repo}"));
                }
                remove_member_in(m, repo, *principal)
            }
            // A vote the owner approves offers (awaits_owner); the one
            // named takes it (accept_transfer).
            PolicyChange::Transfer { new_owner } => offer_in(m, *new_owner),
            PolicyChange::WasmDeploy { target, source_path } => {
                Principal::from_text(target).map_err(|e| format!("bad target principal: {e}"))?;
                ic_git_types::deploy::check_config_path("source_path", source_path)?;
                crate::deploy::SourceKind::for_repo(m.governed, source_path).map(|_| ())
            }
            PolicyChange::DeployMode { mode } => {
                crate::deploy::DeployMode::parse(mode)?;
                // set_mode has nothing to change the mode of without one.
                if crate::configs::get_wasm(repo).is_none() {
                    return Err(format!("{repo} has no deploy config to set the install mode of; propose WasmDeploy first"));
                }
                Ok(())
            }
            PolicyChange::EvmDeploy { source_path, gas_limit } => crate::configs::check_evm(source_path, *gas_limit),
            // The git side keeps the site config and applies it
            // (`apply_site_root`); here only what it would refuse.
            PolicyChange::SiteRoot { root } => ic_git_types::deploy::check_config_path("a site's root", root),
        }
    }
}

/// Whether a change that has its votes still waits on the owner. A Transfer
/// that would move the repo takes the owner's own approval among its
/// ballots, whatever the count: the votes decide what a repo deploys and
/// who votes on it, and the owner's seat is the one thing they cannot hand
/// on alone. Without it one voter of a repo requiring one vote named
/// themself, was reached by their own ballot, and accepted: the repo was
/// theirs and its owner was nobody on it. No rule on the count holds there
/// (no ballot from the one named, a second approval): under one required
/// vote a voter adds voters alone, and may name a principal that is not
/// one. A Transfer naming the owner moves nothing -- it withdraws an
/// offer -- and goes by its votes, as does one on a repo with no owner.
fn awaits_owner(m: &RepoMeta, repo: &str, change: &PolicyChange) -> bool {
    let PolicyChange::Transfer { new_owner } = change else {
        return false;
    };
    let Some(owner) = m.owner else { return false };
    if *new_owner == owner {
        return false;
    }
    let owner = Approver::from(owner);
    !VoteStore { repo }
        .load(&change.subject())
        .iter()
        .any(|a| a.approver == owner && a.decision == Decision::Approve)
}

/// How many pending policy changes one approver may hold an approval on. A
/// change is pending by approval: the ballot that proposes it is an
/// approval, and a change nobody approves any more is dropped. So the
/// pending list is bounded by this times the approvers, and no one voter
/// can fill it for the others: the changes they hold are theirs to
/// withdraw, and a slot nobody else approves goes with the withdrawal. A
/// single cap on the repo would let one voter propose up to it and lock
/// everyone else's policy changes out, with nothing the others could do
/// but approve one of theirs.
const MAX_HELD_PROPOSALS: usize = 8;

/// A pending or just-decided policy change and where its ballots stand.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct Proposal {
    pub change: PolicyChange,
    pub ballots: Vec<Ballot>,
    pub approvals: u32,
    pub objections: u32,
    pub required: u32,
    pub reached: bool,
}

/// Mark the repo governed, before its app canister's controllers change:
/// the flag locks the policy, and the lock must hold while the controller
/// call is in flight, or the owner could set required votes to 0 meanwhile
/// and the repo would end up governed in name while every push deploys
/// unapproved into a canister this canister alone controls. The caller
/// clears the flag again (`unmark_governed`) if the controller call fails.
/// Owner only: an operator may do anything to this canister, but handing a
/// tenant's backend to it is the tenant's decision. Refused with no app
/// canister, when already governed (a second call while the first is in
/// flight included), or with required votes at 0: governing a repo whose
/// pushes deploy unapproved would lock in nothing. Returns the app canister.
pub fn mark_governed(repo: &str, who: &Principal) -> Result<Principal, String> {
    let mut m = meta(repo).ok_or_else(|| format!("no such repo: {repo}"))?;
    if !is_owner(&m, who) {
        return Err(format!("{who} does not own repo {repo}; only the owner can govern it"));
    }
    if m.governed {
        return Err(format!("repo {repo} is already governed"));
    }
    let app = m
        .app_canister
        .ok_or_else(|| format!("repo {repo} has no app canister; call create_app_canister"))?;
    if m.required_votes == 0 {
        return Err("set required votes to 1 or more first: a governed repo deploys only approved commits".into());
    }
    if let Some(cfg) = crate::configs::get_wasm(repo) {
        crate::deploy::SourceKind::for_repo(true, &cfg.source_path)
            .map_err(|e| format!("{e}; point the deploy config at a committed .wasm first"))?;
    }
    // The handover's controller call and this one's must not race: the
    // later to land would decide, and the handover's names the owner.
    if app_handover_owed(repo).is_some() {
        return Err(format!(
            "{repo}'s app canister's controllers have not yet followed its last change of owner; \
             call accept_transfer to finish that first"
        ));
    }
    m.governed = true;
    // An offer the owner made alone does not outlive the owner's say: from
    // here a new owner is offered by a vote, with the owner's approval in
    // it (awaits_owner). (It stays withdrawn if the
    // controller call fails and the flag comes off.)
    m.pending_owner = None;
    save_meta(repo, &m);
    Ok(app)
}

/// The controller call `mark_governed` was made for has failed: the app
/// canister is as it was, so the repo is not governed after all. The only
/// way the flag comes off.
pub fn unmark_governed(repo: &str) {
    if let Some(mut m) = meta(repo) {
        m.governed = false;
        save_meta(repo, &m);
    }
}

/// Cast a ballot on a policy change. Any approver may; the change is
/// validated against the current policy before the ballot is taken, and
/// applied -- to the metadata here, to the deploy config by the caller when
/// `apply_deploy` is returned -- by the approval that finds approvals minus
/// objections at the threshold. Its ballots are then cleared, so proposing the same change
/// again later starts from nothing. A Transfer to a new owner is the one
/// change the count does not decide alone: it waits, pending and reported
/// as not reached, until the owner's approval is among its ballots
/// (`awaits_owner`).
///
/// A change is proposed by approving it: the first ballot on a change not
/// pending must be an approval (there is nothing to reject yet), and a
/// pending change whose approvals fall to none -- its approvers having
/// replaced theirs with rejections -- is withdrawn, ballots and all. Each
/// approver holds at most `MAX_HELD_PROPOSALS` pending changes that way.
///
/// Works on an ungoverned repo too, where the owner could also just make
/// the change -- but not with no votes required: under K = 0 every subject
/// is reached at once, so any voter's ballot would apply any change (the
/// repo to themselves, say). There is nothing to vote on; the owner changes
/// it.
pub async fn propose_policy_change(
    repo: &str,
    who: &Principal,
    change: PolicyChange,
    decision: Vote,
    reason: Option<String>,
) -> Result<(Tally, Option<PolicyChange>), String> {
    let mut m = can_vote(repo, who)?;
    if m.required_votes == 0 {
        return Err(format!("{repo} requires no votes, so there is nothing to vote on; the owner changes its policy directly"));
    }
    let subj = change.subject();
    let mut list = pending_changes(repo, &m);
    let pending = list.contains(&change);
    if !pending && decision != Vote::Approve {
        return Err(format!("no such policy change is pending on {repo}; a change is proposed by approving it"));
    }
    if let Err(e) = change.check(&m, repo) {
        if pending {
            // It could apply when proposed; the policy has moved under it
            // since (a voter it would remove left, say). Every later ballot
            // would be refused here, so it is dropped, ballots and all,
            // rather than listed as pending for good.
            VoteStore { repo }.save(&subj, Vec::new());
            list.retain(|p| p != &change);
            save_pending(repo, &mut m, &list);
            save_meta(repo, &m);
            crate::mirrors::flush(repo).await;
            return Err(format!("{e}; the pending proposal is dropped"));
        }
        return Err(e);
    }
    if !pending && held_proposals(repo, &list, who) >= MAX_HELD_PROPOSALS {
        return Err(format!(
            "{who} already approves {MAX_HELD_PROPOSALS} pending policy changes on {repo}; \
             withdraw one (a Reject ballot on it) or see one decided first"
        ));
    }
    let reason = ballot_reason(decision, reason)?;
    let mut approval = Approval::new(Approver::from(*who), decision.into(), now_ns());
    approval.reason = reason;
    let mut tally = ic_multisig::record(&mut VoteStore { repo }, &policy(&m), &subj, approval)
        .map_err(|e| e.to_string())?;
    // Read after the ballot is recorded, so the owner's own counts.
    if tally.reached && awaits_owner(&m, repo, &change) {
        tally.reached = false;
    }
    // Only an approval applies a change. A pending change can come to
    // have its votes with no ballot cast on it: the threshold was lowered,
    // or an objector was removed. Until 2026-11 the next ballot of any
    // kind then applied it, a rejection or an objection included, in the
    // name of the one voter who had just said no. It stays pending, and
    // reported as not reached, until an approver says yes with the policy
    // as it now is; an earlier approver may say it again.
    if tally.reached && decision != Vote::Approve {
        tally.reached = false;
    }
    let mut apply = None;
    if tally.reached {
        // `check` just passed on this same `m`, so this applies.
        change.apply_to(&mut m, repo)?;
        if matches!(change, PolicyChange::WasmDeploy { .. } | PolicyChange::DeployMode { .. } | PolicyChange::EvmDeploy { .. }) {
            apply = Some(change.clone());
        }
        if let PolicyChange::SiteRoot { root } = &change {
            // The git side keeps the site config, and may not take it (it
            // is away, or frozen for the move): the change stays pending,
            // ballots and all, until it has (`apply_site_root`), so the
            // next approval applies one it did not take rather than its
            // votes going with it. The round that reached it is numbered,
            // so that only an application of this round clears it.
            if !pending {
                list.push(change.clone());
            }
            site_round_reached(repo, root);
            apply = Some(change);
        } else {
            VoteStore { repo }.save(&subj, Vec::new());
            list.retain(|p| p != &change);
        }
    } else if tally.approvals == 0 {
        // The last approval it had was just replaced: withdrawn. The other
        // ballots go with it; they were on a change nobody proposes.
        VoteStore { repo }.save(&subj, Vec::new());
        list.retain(|p| p != &change);
    } else if !pending {
        list.push(change);
    }
    save_pending(repo, &mut m, &list);
    save_meta(repo, &m);
    crate::mirrors::flush(repo).await;
    Ok((tally, apply))
}

/// Apply a site root its votes reached (`propose_policy_change` returns
/// it, still pending): ask the git side, which keeps the site config, to
/// serve from it, and clear the change once it has. If it has not, the
/// change stays pending with its ballots, and the next approval of it
/// applies it.
///
/// What it applies and clears is the round of the change that has reached
/// its votes, as numbered when it reached them (`site_round_reached`) and
/// read before the git side is asked. Two approvals of a reached root can
/// each be applying it at once; once one has cleared it, a voter may
/// propose the same root again, a new round short of its votes. The other
/// application, answered later, finds a round of another number, or none,
/// and leaves it and its ballots be; one that starts only once its round
/// is gone (its ballot's flush awaited first) finds no round that has
/// reached, and asks nothing.
pub async fn apply_site_root(repo: &str, change: &PolicyChange) -> Result<(), String> {
    let PolicyChange::SiteRoot { root } = change else {
        return Ok(());
    };
    let Some(round) = site_rounds(repo).get(root).copied() else {
        // Applied (or withdrawn) by another ballot since this one reached
        // it: a later round of the same root is not this ballot's.
        return Ok(());
    };
    let failed = match crate::to_git::set_site(repo, root.clone()).await {
        Ok(Ok(())) => {
            crate::provenance::site_root_taken(repo, root);
            None
        }
        Ok(Err(e)) => Some(e),
        Err(f) => Some(f.to_string()),
    };
    if let Some(e) = failed {
        return Err(format!(
            "the change has its votes, but the git side did not take the site root ({e}); \
             it stays pending, and the next approval of it applies it"
        ));
    }
    // Read again: other ballots may have landed while the git side
    // answered. Cleared only if the round this applied is still the one
    // pending: another application may have cleared it, and a new round of
    // the same root begun.
    if site_rounds(repo).get(root) != Some(&round) {
        return Ok(());
    }
    if let Some(mut m) = meta(repo) {
        let mut list = pending_changes(repo, &m);
        VoteStore { repo }.save(&change.subject(), Vec::new());
        list.retain(|p| p != change);
        save_pending(repo, &mut m, &list);
        save_meta(repo, &m);
    }
    Ok(())
}

/// The rounds of a repo's pending site roots that have reached their
/// votes: root -> the round's number. A round is numbered when its votes
/// first reach it and keeps the number until it leaves the pending list
/// (`save_pending`), applied, withdrawn or dropped; the same root proposed
/// again is a new round, numbered anew if it reaches. Numbers come from
/// one counter and are never reused.
const SITE_ROUNDS: &str = "tenancy:site-rounds:";
const SITE_ROUND_NEXT: &str = "tenancy:site-round-next";

fn site_rounds_key(repo: &str) -> String {
    format!("{SITE_ROUNDS}{repo}")
}

fn site_rounds(repo: &str) -> BTreeMap<String, u64> {
    crate::kv::get_json(&site_rounds_key(repo)).unwrap_or_default()
}

fn save_site_rounds(repo: &str, rounds: &BTreeMap<String, u64>) {
    if rounds.is_empty() {
        crate::kv::remove(&site_rounds_key(repo));
    } else {
        crate::kv::set_json(&site_rounds_key(repo), rounds);
    }
}

/// The pending site root `root` has reached its votes: its round's number,
/// given now if this is the ballot that first reached it.
fn site_round_reached(repo: &str, root: &str) -> u64 {
    let mut rounds = site_rounds(repo);
    if let Some(n) = rounds.get(root) {
        return *n;
    }
    let n: u64 = crate::kv::get_json(SITE_ROUND_NEXT).unwrap_or(1);
    crate::kv::set_json(SITE_ROUND_NEXT, &(n + 1));
    rounds.insert(root.to_string(), n);
    save_site_rounds(repo, &rounds);
    n
}

/// Where a repo's pending policy changes are kept: apart from its record
/// (`RepoMeta`), which every call on the repo reads whole and which the
/// rent tick and `create_repo`'s label check read for every repo. Up to
/// `MAX_HELD_PROPOSALS` for each approver, with paths of up to
/// `MAX_CONFIG_PATH` bytes: kept in the record, that was some 160 KB a
/// repo's approvers could add for nothing, in every walk of all repos.
const PENDING: &str = "tenancy:pending:";

fn pending_key(repo: &str) -> String {
    format!("{PENDING}{repo}")
}

/// The repo's pending policy changes: those kept apart, then any a record
/// written before 2026-12 still holds (`RepoMeta::proposals`), which the
/// next write of them moves out (`save_pending`).
fn pending_changes(repo: &str, m: &RepoMeta) -> Vec<PolicyChange> {
    let mut list: Vec<PolicyChange> = crate::kv::get_json(&pending_key(repo)).unwrap_or_default();
    for c in &m.proposals {
        if !list.contains(c) {
            list.push(c.clone());
        }
    }
    list
}

/// Keep `list` as the repo's pending changes, and take them out of a
/// record that still held them; the caller saves `m`.
fn save_pending(repo: &str, m: &mut RepoMeta, list: &[PolicyChange]) {
    m.proposals.clear();
    if list.is_empty() {
        crate::kv::remove(&pending_key(repo));
    } else {
        crate::kv::set_json(&pending_key(repo), &list);
    }
    // A site root's round ends as it leaves the list, however it leaves.
    let mut rounds = site_rounds(repo);
    let before = rounds.len();
    rounds.retain(|root, _| list.iter().any(|c| matches!(c, PolicyChange::SiteRoot { root: r } if r == root)));
    if rounds.len() != before {
        save_site_rounds(repo, &rounds);
    }
}

/// The pending changes `who` holds an approval on.
fn held_proposals(repo: &str, list: &[PolicyChange], who: &Principal) -> usize {
    let me = Approver::from(*who);
    list
        .iter()
        .filter(|c| {
            VoteStore { repo }
                .load(&c.subject())
                .iter()
                .any(|a| a.approver == me && a.decision == Decision::Approve)
        })
        .count()
}

/// The repo's pending policy changes, each with its ballots and count.
pub fn proposals(repo: &str) -> Vec<Proposal> {
    let Some(m) = meta(repo) else { return Vec::new() };
    let pol = policy(&m);
    pending_changes(repo, &m)
        .iter()
        .map(|change| {
            let subj = change.subject();
            let records = VoteStore { repo }.load(&subj);
            let ballots = Ballots::assume_checked(&subj, records.clone());
            let t = ic_multisig::tally_checked(&pol, &subj, &ballots);
            Proposal {
                change: change.clone(),
                ballots: records.into_iter().filter_map(|a| ballot(a, Some(&pol))).collect(),
                approvals: t.approvals,
                objections: t.objections,
                required: t.required,
                reached: t.reached && !awaits_owner(&m, repo, change),
            }
        })
        .collect()
}

/// Repos a principal owns or is a member of.
pub fn repos_of(p: &Principal) -> Vec<String> {
    if crate::kv::get_json::<bool>(PEOPLE_INDEXED).is_none() {
        return crate::records::repo_meta_all::<RepoMeta>().into_iter().filter(|(_, m)| people(m).contains(p)).map(|(name, _)| name).collect();
    }
    let prefix = format!("{PEOPLE}{p}:");
    crate::kv::keys_with_prefix(&prefix).into_iter().filter_map(|k| k.strip_prefix(&prefix).map(str::to_string)).collect()
}

// --- votes ----------------------------------------------------------------------
//
// The rules -- who counts, one ballot per approver, threshold reached or not
// -- live in the ic-multisig crate, shared with ic-vote. This module only
// supplies the policy (owner plus voters, threshold = required_votes), the
// subject (the commit), and storage over the VOTES stable map, scoped by repo.

use ic_multisig::{Approval, Approver, Ballots, Decision, Policy, Store, Subject};
pub use ic_multisig::Tally;

/// Which way a ballot goes. Approve counts 1, Reject 0 (a "no", or an
/// approval withdrawn), Object -1 with a reason: a commit passes when
/// approvals minus objections reach the threshold. The crate's `Decision`
/// with ic-git's candid name.
#[derive(CandidType, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vote {
    Approve,
    Reject,
    Object,
}

impl Vote {
    /// The vote as the feed and the JSON API say it.
    pub fn as_str(self) -> &'static str {
        match self {
            Vote::Approve => "approve",
            Vote::Reject => "reject",
            Vote::Object => "object",
        }
    }
}

impl From<Vote> for Decision {
    fn from(v: Vote) -> Self {
        match v {
            Vote::Approve => Decision::Approve,
            Vote::Reject => Decision::Reject,
            Vote::Object => Decision::Object,
        }
    }
}

impl From<Decision> for Vote {
    fn from(d: Decision) -> Self {
        match d {
            Decision::Approve => Vote::Approve,
            Decision::Reject => Vote::Reject,
            Decision::Object => Vote::Object,
        }
    }
}

/// A ballot as the API reports it. Converted from the crate's record.
/// `approve` stays for clients that predate `decision`.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Ballot {
    pub principal: Principal,
    pub approve: bool,
    pub decision: Vote,
    pub reason: Option<String>,
    pub at_ns: u64,
    /// Whether the tally counts this ballot: its caster is the owner or a
    /// voter right now. A ballot stays on record when its caster leaves the
    /// policy, and stops counting.
    pub counts: bool,
}

/// The API view of a stored record under `pol`, the repo's policy if it has
/// one. `None` only for an approver that is not a principal, which this
/// store never writes: every ballot here comes from an authenticated caller.
fn ballot(a: Approval, pol: Option<&Policy>) -> Option<Ballot> {
    Some(Ballot {
        principal: a.approver.principal()?,
        counts: pol.is_some_and(|p| p.is_approver(&a.approver)),
        approve: a.approves(),
        decision: a.decision.into(),
        reason: a.reason,
        at_ns: a.at_ns,
    })
}

fn policy(m: &RepoMeta) -> Policy {
    let approvers = m
        .owner
        .iter()
        .copied()
        .chain(
            m.members
                .iter()
                .filter(|x| x.role == Role::Voter)
                .map(|x| x.principal),
        )
        .map(Approver::from);
    Policy::new(approvers, m.required_votes)
}

/// The policy must stay reachable: `record` refuses every ballot under a
/// threshold above the approver count, so the mutators that raise the
/// threshold or shrink the approver set check here before saving.
fn check_policy(m: &RepoMeta) -> Result<(), String> {
    policy(m)
        .validate()
        .map_err(|e| format!("{e}; lower required_votes or add voters first"))
}

fn subject(oid: &Oid) -> Subject {
    Subject::of_short_hash("commit", oid.as_slice())
}

/// Ballots of one repo, keyed in the VOTES map by the subject key.
struct VoteStore<'a> {
    repo: &'a str,
}

impl Store for VoteStore<'_> {
    fn load(&self, subject: &Subject) -> Vec<Approval> {
        crate::records::votes_get(self.repo, &subject.key()).unwrap_or_default()
    }

    fn save(&mut self, subject: &Subject, ballots: Vec<Approval>) {
        crate::records::votes_set(self.repo, &subject.key(), &kept_ballots(self.repo, ballots));
    }
}

/// The most ballots kept under one subject. Each approver has one, the
/// latest, and a repo has at most `MAX_MEMBERS` voters and its owner, so
/// a list past this is mostly of principals who vote no longer.
pub const MAX_BALLOTS: usize = 4 * (MAX_MEMBERS + 1);

/// The ballots to store under a subject: all of them, up to
/// `MAX_BALLOTS`; past that, the oldest of those whose approver is not
/// one now (the owner and the voters) are dropped, and no ballot of one
/// who is. A ballot stays on record when its voter is removed, and until
/// 2026-12 with no end: an owner who changed voter principals over and
/// over grew one stored list by a ballot each time, up to a kilobyte
/// with its reason, read whole at every later ballot on the commit and
/// by `get_votes`, in storage no rent is charged for.
fn kept_ballots(repo: &str, mut ballots: Vec<Approval>) -> Vec<Approval> {
    if ballots.len() <= MAX_BALLOTS {
        return ballots;
    }
    let now: Vec<Approver> = meta(repo).map(|m| mirrored(&m).2.into_iter().map(Approver::from).collect()).unwrap_or_default();
    let mut gone: Vec<u64> = ballots.iter().filter(|b| !now.contains(&b.approver)).map(|b| b.at_ns).collect();
    gone.sort_unstable();
    let mut drop = ballots.len() - MAX_BALLOTS;
    // The oldest `drop` of them, each at most once where times are equal.
    let Some(&cut) = gone.get(drop.saturating_sub(1)) else { return ballots };
    ballots.retain(|b| {
        let out = drop > 0 && b.at_ns <= cut && !now.contains(&b.approver);
        drop -= usize::from(out);
        !out
    });
    ballots
}

pub fn votes(repo: &str, commit_hex: &str) -> Vec<Ballot> {
    let Ok(oid) = parse_oid(commit_hex) else {
        return Vec::new();
    };
    let pol = meta(repo).map(|m| policy(&m));
    VoteStore { repo }
        .load(&subject(&oid))
        .into_iter()
        .filter_map(|a| ballot(a, pol.as_ref()))
        .collect()
}

/// The count of a commit's stored ballots under `pol`.
fn count(repo: &str, pol: &Policy, oid: &Oid) -> Tally {
    // These ballots came out of the store `record` wrote, and each was
    // checked on the way in (the caller was authenticated by the IC; there
    // is no signature to verify). The crate is told so, rather than asked
    // to re-verify a list that has nothing to verify.
    count_subject(repo, pol, &subject(oid))
}

fn count_subject(repo: &str, pol: &Policy, subj: &Subject) -> Tally {
    let ballots = Ballots::assume_checked(subj, VoteStore { repo }.load(subj));
    ic_multisig::tally_checked(pol, subj, &ballots)
}

/// A count as ic-git reports it: the same answer as `approved`. With no
/// votes required an objection is on record but gates nothing, where the
/// crate alone would have it wait for an approval.
fn ungated(mut t: Tally, m: &RepoMeta) -> Tally {
    t.reached |= m.required_votes == 0;
    t
}

/// The standing of a commit under its repo's policy: the ballots that count
/// and whether they reach the threshold. With no votes required there is
/// nothing to count, and `reached` is true. `None` for a repo that does
/// not exist, or a commit id that does not parse.
pub fn tally(repo: &str, commit_hex: &str) -> Option<Tally> {
    let m = meta(repo)?;
    let oid = parse_oid(commit_hex).ok()?;
    Some(ungated(count(repo, &policy(&m), &oid), &m))
}

/// A ballot's reason as it is stored, or why the ballot is refused: trimmed,
/// and an empty one is no reason. An objection must have one, and none may
/// be longer than 1 KB. The rule is the crate's (`Approval::validate`); it
/// is here so the consent message describes only a ballot `cast_ballot`
/// would accept.
pub fn ballot_reason(decision: Vote, reason: Option<String>) -> Result<Option<String>, String> {
    let mut probe = Approval::new(Approver::from_bytes(Vec::new()), decision.into(), 0);
    probe.reason = reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty());
    probe.validate().map_err(|e| e.to_string())?;
    Ok(probe.reason)
}

/// A ballot cast: the tally it leaves -- approvals and objections so far,
/// the threshold, and whether it is reached -- and whether the threshold
/// was reached before it, read once the git side had answered, so the
/// feed can tell a ballot that reached it from one cast after.
#[derive(Clone, Debug)]
pub struct Cast {
    pub tally: Tally,
    pub was_reached: bool,
}

/// Cast or replace a ballot. An objection must give a reason (at most 1 KB);
/// a reason on an approval or rejection is kept but not required.
///
/// The git side is asked whether this is a commit of the repo before the
/// ballot is counted (`GitSide::has_commit`); one it does not answer for is
/// not cast, and the voter asks again. Until 2026-11 it was asked only
/// whether it held the object, so a ballot was taken on any blob or tree
/// in the store and on any other repo's commits: each a record kept for
/// good, and with one required vote an entry in the approved set that is
/// sent to the git side whole.
pub async fn cast_ballot(
    repo: &str,
    who: &Principal,
    commit_hex: &str,
    decision: Vote,
    reason: Option<String>,
) -> Result<Cast, String> {
    can_vote(repo, who)?;
    let oid = parse_oid(commit_hex)?;
    let key = subject(&oid).key();
    let no_such = || format!("no such commit in {repo}: {commit_hex} (a ballot is on a commit within reach of one of the repo's refs)");
    let unanswered = |f: &dyn std::fmt::Display| format!("the git side did not say whether it holds {commit_hex} ({f}); the ballot is not cast, try again");
    // With the list of counted commits full and this commit not on it,
    // the one question becomes where every commit on the list stands,
    // this one with them: the ballot is cast only with room made for it,
    // so the list keeps its end whatever the git side does. The list is
    // read again after the plain question is answered: other ballots are
    // cast while it is awaited, and one that took the last room leaves
    // this one to ask for the standings after all. Nothing is awaited
    // between the last look at the list and the ballot's place on it.
    let mut held = false;
    let standings = loop {
        let list = counted(repo);
        if counted_full(&list, &key) {
            let keys: Vec<String> = list.into_iter().map(|c| c.key).chain([key.clone()]).collect();
            match crate::to_git::standings(repo, keys.clone()).await {
                Ok(s) if s.len() != keys.len() => return Err(unanswered(&"it answered for another number of commits")),
                Ok(s) if s.last() == Some(&Standing::Gone) => return Err(no_such()),
                Ok(s) => break Some(keys.into_iter().zip(s).collect::<BTreeMap<_, _>>()),
                Err(f) => return Err(unanswered(&f)),
            }
        }
        if held {
            break None;
        }
        match crate::to_git::has_commit(repo, &oid).await {
            Ok(true) => held = true,
            Ok(false) => return Err(no_such()),
            Err(f) => return Err(unanswered(&f)),
        }
    };
    // The policy may have changed while the git side answered.
    let m = can_vote(repo, who)?;
    let was_reached = ungated(count(repo, &policy(&m), &oid), &m).reached;
    let mut approval = Approval::new(Approver::from(*who), decision.into(), now_ns());
    approval.reason = ballot_reason(decision, reason)?;
    let tally = ic_multisig::record(&mut VoteStore { repo }, &policy(&m), &subject(&oid), approval).map_err(|e| e.to_string())?;
    let reached = tally.reached;
    let tally = ungated(tally, &m);
    count_in(repo, &m, &key, now_ns(), standings.as_ref());
    note_ballot(repo, &m, &key, reached, standings.is_some());
    // The write asks the git side to retry the served commit's deploy
    // (mirrors::mark_ballot): the site and the app follow the approvals
    // there (phase 3, step 9). It asks for no job this side would not
    // take (deploy::takes), and then the commit's status says why its
    // approval deployed nothing.
    if reached && m.required_votes > 0 {
        crate::deploy::not_asked(repo, commit_hex);
    }
    crate::mirrors::mark_ballot(repo);
    crate::mirrors::flush(repo).await;
    Ok(Cast { tally, was_reached })
}

/// The original two-way ballot, kept for clients that predate objections.
pub async fn vote(
    repo: &str,
    who: &Principal,
    commit_hex: &str,
    approve: bool,
) -> Result<Cast, String> {
    let decision = if approve { Vote::Approve } else { Vote::Reject };
    cast_ballot(repo, who, commit_hex, decision, None).await
}

/// May the deploy queue run this commit? Yes when the repo requires no votes
/// (the default) or enough voters have approved. No for a repo with no
/// record: nothing says it requires no votes. Until 2026-12 that was a yes
/// (audit 2026-12-21, a low), which only each caller's own check that the
/// repo exists kept from being an approval of anything.
pub fn approved(repo: &str, commit_hex: &str) -> bool {
    let Some(m) = meta(repo) else { return false };
    if m.required_votes == 0 {
        return true;
    }
    let Ok(oid) = parse_oid(commit_hex) else { return false };
    reached(repo, &policy(&m), &oid)
}

fn reached(repo: &str, pol: &Policy, oid: &Oid) -> bool {
    count(repo, pol, oid).reached
}

// --- charges ------------------------------------------------------------------------

/// Charge a push of `bytes` against the repo owner and attribute them to
/// the repo. Called before the pack is ingested; an `Err` means the push
/// must be refused untouched.
pub fn charge_push(repo: &str, bytes: usize) -> Result<(), String> {
    charge(repo, PushCharge { bytes: bytes as u64, ..PushCharge::default() })
}

/// Charge a push as the git side asks (`PushCharge`): the larger of its
/// bytes' price and its read (`Cover::charge`). A push that stores its
/// bytes is refused unless the balance pays the fee, and its bytes count
/// for rent. One the git side refused once it was taken in stores nothing
/// and counts none, and pays what the balance holds, up to its fee: this
/// canister paid to take it in and read it, and refused for want of the
/// fee it would have cost its payer nothing. Answered, the fee is counted
/// as charged to the payer the git side named (`count_charged`).
///
/// What the git side asks is checked as far as this side can (audit item
/// 7): a charge for more than any push comes to is refused, and an owner
/// is charged no more for pushes than the hour's allowance
/// (`push_fees_per_hour`, `push_allowance`). A push whose fee is over
/// what is left of it is refused, and a refused push pays no more of it
/// than is left.
pub fn charge(repo: &str, c: PushCharge) -> Result<(), String> {
    charge_in(repo, meta(repo), c)
}

/// A push's charge as the git side sends it: the payer it names is held
/// to who pays (`payer_named`), and the push is charged (`charge`), on
/// one read of the repo's record.
pub fn charge_named(repo: &str, c: PushCharge) -> Result<(), String> {
    let m = meta(repo);
    if let Some(m) = &m {
        payer_named_in(repo, m, c.payer);
    }
    charge_in(repo, m, c)
}

/// `charge`, of the repo whose record the caller just read.
fn charge_in(repo: &str, m: Option<RepoMeta>, c: PushCharge) -> Result<(), String> {
    use PushFeeRefused::{Allowance, Balance};
    if c.bytes > MAX_CHARGED_BYTES || c.read > MAX_CHARGED_READ || c.job > MAX_JOB_BYTES as u64 {
        return Err(format!(
            "a charge for {} bytes, a read of {} cycles and a job of {} bytes is more than any push comes to ({MAX_CHARGED_BYTES} bytes, {MAX_CHARGED_READ} cycles, a job of {MAX_JOB_BYTES})",
            c.bytes, c.read, c.job
        ));
    }
    let mut m = m.ok_or_else(|| format!("no such repo: {repo}"))?;
    let p = pricing();
    // The job's bytes are charged and not stored: only `bytes` counts
    // toward the repo's rent below.
    let fee = push_cover(&p).charge_job(c.bytes, c.read, c.job);
    if exempt(&m) {
        // No fee, but an owned repo still counts its bytes: if the owner
        // stops being an operator, rent covers what was pushed meanwhile.
        // An ownerless repo has no one to charge them to.
        if !c.refused && m.owner.is_some() {
            first_bytes(&mut m);
            m.storage_bytes = m.storage_bytes.saturating_add(c.bytes);
            save_counts(repo, &m);
        }
        count_charged(c.payer, fee);
        return Ok(());
    }
    let owner = m.owner.expect("non-exempt repo has an owner");
    if c.refused {
        // Taken whatever the repo owes in rent: the work is done.
        let (hourly, now) = (push_fees_per_hour(&p), now_ns());
        let left = push_allowance(&owner, hourly, now);
        let account = account(&owner);
        let balance = account.balance;
        let take = fee.min(balance).min(left);
        if take > 0 {
            debit_account(&owner, account, take, "a refused push")?;
            set_push_allowance(&owner, left - take, now);
            crate::funding::earn(take);
        }
        // The git side counts the whole fee off the cover: one the
        // allowance held back would leave it short of what the balance
        // still pays for, and the allowance spent is a cover to hear of.
        if take < fee.min(balance) {
            allowance_held_back(&owner, c.payer);
        }
    } else {
        paying(repo, &m)?;
        match take_push_fee(repo, &owner, &p, fee, "push", "this push's fee of") {
            Ok(()) => {}
            // The git side read it on a cover the allowance no longer
            // pays for (one written before the allowance, or since spent).
            // It charges the push as refused, its request and read, up to
            // what is left: the wait is from an allowance spent.
            Err(Allowance(e)) => {
                allowance_held_back(&owner, c.payer);
                return Err(e);
            }
            Err(Balance(e)) => return Err(e),
        }
        first_bytes(&mut m);
        m.storage_bytes = m.storage_bytes.saturating_add(c.bytes);
        save_counts(repo, &m);
        // The job's bytes are paid for: its arrival is not charged them
        // again (deploy::accept).
        crate::deploy::carry_paid(repo, c.job);
    }
    count_charged(c.payer, fee);
    Ok(())
}

/// Who pays for work done for `repo`, the one rule every charge starts
/// from: nobody for an exempt repo (`None`), nobody at all for one behind
/// on its rent, which is refused until a deposit clears it, and otherwise
/// its owner. Until 2026-12 each charge wrote the rule out, and two had
/// lost its second part: a repo behind on rent could still name domains
/// and fund its app canister ahead of what it owed.
fn paying(repo: &str, m: &RepoMeta) -> Result<Option<Principal>, String> {
    let owner = payer(m);
    if owner.is_some() && m.delinquent {
        return Err(format!("repo {repo} is behind on storage rent; deposit cycles to resume"));
    }
    Ok(owner)
}

/// The git side's fee for a push's request, bytes and read at these
/// prices, with no balance behind it: what prices work, not what covers it.
fn push_cover(p: &Pricing) -> Cover {
    Cover::of(0, 0, p.push_base, p.push_per_byte)
}

/// Why a fee the git side asked for was not taken: the owner's hour of
/// push fees is spent, or the balance is short.
enum PushFeeRefused {
    Allowance(String),
    Balance(String),
}

impl From<PushFeeRefused> for String {
    fn from(r: PushFeeRefused) -> String {
        match r {
            PushFeeRefused::Allowance(e) | PushFeeRefused::Balance(e) => e,
        }
    }
}

/// Take a fee the git side asked for (a push's, a step of a copy's) from
/// `owner`, within the hour's allowance of such fees (`push_allowance`):
/// one that does not fit is refused, saying when it will. The fee is
/// git-side work and funds the git canister. `what` is the entry in the
/// account, `noun` what the refusal calls the fee.
fn take_push_fee(repo: &str, owner: &Principal, p: &Pricing, fee: u64, what: &str, noun: &str) -> Result<(), PushFeeRefused> {
    let (hourly, now) = (push_fees_per_hour(p), now_ns());
    let left = push_allowance(owner, hourly, now);
    if fee > left {
        let minutes = (fee as u128 * 60).div_ceil(hourly.max(1) as u128);
        return Err(PushFeeRefused::Allowance(format!(
            "repo {repo}'s owner has been charged the push fees an hour allows ({hourly} cycles, push_fees_per_hour); {noun} {fee} cycles fits again within {minutes} minutes"
        )));
    }
    debit(owner, fee, what).map_err(PushFeeRefused::Balance)?;
    set_push_allowance(owner, left - fee, now);
    crate::funding::earn(fee);
    Ok(())
}

const HOUR_NS: u64 = 3_600_000_000_000;

/// Each owner's push allowance as last spent (`push_allowance`): what was
/// left, and when, under this prefix and the owner's principal. An owner
/// with no entry has it whole. The hourly tick drops an entry once it is
/// whole again (`refresh_allowance_covers`).
const ALLOWANCE: &str = "tenancy:push-allowance:";

fn allowance_key(owner: &Principal) -> String {
    format!("{ALLOWANCE}{owner}")
}

/// What `owner` may still be charged for pushes at `now`, of an hourly
/// allowance of `hourly`: that, less what pushes were charged, each charge
/// given back evenly over the hour after it.
fn push_allowance(owner: &Principal, hourly: u64, now: u64) -> u64 {
    match crate::kv::get_json::<(u64, u64)>(&allowance_key(owner)) {
        None => hourly,
        Some((left, at)) => {
            let back = hourly as u128 * now.saturating_sub(at) as u128 / HOUR_NS as u128;
            (left as u128 + back).min(hourly as u128) as u64
        }
    }
}

/// Record what `owner` has `left` of the allowance at `now`.
fn set_push_allowance(owner: &Principal, left: u64, now: u64) {
    crate::kv::set_json(&allowance_key(owner), &(left, now));
}

/// The allowance held a charge back: the git side's cover of the owner,
/// and of the payer it named if another, is written again now, at what
/// is left, and an hour from now, when it is whole.
fn allowance_held_back(owner: &Principal, named: Option<Principal>) {
    for p in std::iter::once(*owner).chain(named.filter(|n| n != owner)) {
        crate::mirrors::mark_cover(&p);
        mark_cover_in_an_hour(p);
    }
}

#[cfg(not(any(test, feature = "testing")))]
fn mark_cover_in_an_hour(p: Principal) {
    ic_cdk_timers::set_timer(std::time::Duration::from_nanos(HOUR_NS), async move {
        crate::mirrors::mark_cover(&p);
    });
}

#[cfg(any(test, feature = "testing"))]
fn mark_cover_in_an_hour(_: Principal) {}

/// At the hourly tick: write again the cover of every owner whose
/// allowance has been spent since it was last whole, since the git side
/// counts what is spent of a cover and not what comes back, and forget
/// the allowances whole again. A timer set by `allowance_held_back` does
/// not outlive an upgrade; this does.
pub fn refresh_allowance_covers(now: u64) {
    let hourly = push_fees_per_hour(&pricing());
    for key in crate::kv::keys_with_prefix(ALLOWANCE) {
        let Ok(owner) = Principal::from_text(&key[ALLOWANCE.len()..]) else {
            crate::kv::remove(&key);
            continue;
        };
        if push_allowance(&owner, hourly, now) >= hourly {
            crate::kv::remove(&key);
        }
        crate::mirrors::mark_cover(&owner);
    }
}

/// Charge a deploy-queue action (an IC install, an EVM deploy or publish).
/// Returns who paid, `None` for an exempt repo, so a caller whose action
/// then fails before consuming anything can `refund` that principal.
pub fn charge_action(repo: &str, cycles: u64, what: &str) -> Result<Option<Principal>, String> {
    let Some(owner) = paying(repo, &existing(repo)?)? else { return Ok(None) };
    debit(&owner, cycles, what)?;
    Ok(Some(owner))
}

/// Would `charge_action` take `cycles` for `repo` now? Asked before work a
/// charge follows only once it is done: a deploy's job, or a record's
/// artifact, is asked of the git side and carried across (up to 32 MiB)
/// before the action is charged, and until 2026-12 an owner with no
/// balance had that done as often as they asked, for nothing.
///
/// `Ok` is who pays for that work (`charge_carried`): the owner as of
/// now, `None` for an exempt repo. Named here, before the wait, so a repo
/// that changes hands while the git side answers does not have its new
/// owner pay for what the old one asked.
pub fn covers_action(repo: &str, cycles: u64, what: &str) -> Result<Option<Principal>, String> {
    covers(repo, cycles, what).map_err(|e| format!("{e}; nothing was asked of the git side"))
}

/// `covers_action`, for a caller that asked nothing of the git side or
/// has its answer already (`deploy::takes`): who pays, or why the repo's
/// payer does not cover `cycles`.
pub fn covers(repo: &str, cycles: u64, what: &str) -> Result<Option<Principal>, String> {
    let Some(owner) = paying(repo, &existing(repo)?)? else { return Ok(None) };
    let have = balance(&owner);
    if have < cycles {
        return Err(format!("insufficient balance for {what}: need {cycles} cycles, have {have}"));
    }
    Ok(Some(owner))
}

/// The most bytes `charge_carried` would be paid for by `payer`, the one
/// `covers` named, once `cycles` of their balance are set aside for the
/// action the bytes are for: any number for no payer (an exempt repo), or
/// at a price of nothing.
pub fn pays_to_carry(payer: Option<Principal>, cycles: u64) -> u64 {
    let Some(owner) = payer else { return u64::MAX };
    balance(&owner).saturating_sub(cycles).checked_div(pricing().push_per_byte).unwrap_or(u64::MAX)
}

/// What carrying `bytes` across from the git side costs `payer`, the one
/// `covers_action` named before they were asked for: each priced as a
/// byte a push stores, as a push pays for the job it hands over
/// (`Cover::charge_job`). Charged once they are here, whatever the action
/// they were for then does, and not refunded: the work is done. A balance
/// short of it pays what it has, and the action is refused. Nothing for
/// no payer (an exempt repo).
pub fn charge_carried(payer: Option<Principal>, bytes: u64, what: &str) -> Result<(), String> {
    let Some(owner) = payer else { return Ok(()) };
    let fee = pricing().push_per_byte.saturating_mul(bytes);
    let account = account(&owner);
    let have = account.balance;
    if have >= fee {
        return debit_account(&owner, account, fee, what);
    }
    if have > 0 {
        let _ = debit_account(&owner, account, have, what);
    }
    Err(format!("insufficient balance for {what}: the {bytes} bytes carried from the git side cost {fee} cycles, and the {have} the balance had were taken"))
}

/// Serve the repo's site from `root`, a directory or file of the served
/// commit ("" = the repo's root): owner or operator. The git side keeps
/// the config. On a governed repo it is the voters' (`PolicyChange::
/// SiteRoot`): the root picks which page of an approved tree is the site
/// its users load, as the deploy config picks which module its backend
/// runs, and an owner who picked alone could serve one the voters
/// approved as something else -- a test fixture, an old page.
pub async fn set_site(repo: &str, who: &Principal, operator: bool, root: String) -> Result<(), String> {
    let m = can_admin(repo, who, operator)?;
    locked(&m, "the site root", Some("SiteRoot"))?;
    match crate::to_git::set_site(repo, root.clone()).await {
        Ok(Ok(())) => {
            crate::provenance::site_root_taken(repo, &root);
            Ok(())
        }
        Ok(Err(e)) => Err(e),
        Err(f) => Err(format!("the site config could not be set ({f}); try again")),
    }
}

/// Replace the repo's history (docs/TENANCY.md, "Replacing a repo's
/// history"): its deploy branch is set to `commit_hex`, a commit another
/// of its branches holds, and the commits only the old tip reached are
/// withdrawn, read by no one from then on (git side, reset.rs). How many
/// were withdrawn.
///
/// The owner's alone. An operator is not the owner here, as it is for a
/// repo's settings: what a repo holds is moved by a push and by this,
/// and neither is an operator's hand. A repo with no owner, one of the
/// canister's own, is an operator's. Refused while the repo requires
/// votes or is governed: voters approved commits of the history, and it
/// is not taken from under them.
///
/// Nothing is charged: it is two walks of commits within one message,
/// and no repo's owner makes many. A reset the git side made and whose
/// answer was lost is found made when asked again.
pub async fn reset_history(repo: &str, who: &Principal, operator: bool, commit_hex: &str) -> Result<u64, String> {
    let m = existing(repo)?;
    match m.owner {
        Some(owner) if owner != *who => return Err(format!("{who} does not own repo {repo}: its history is its owner's to replace, and no operator's")),
        None if !operator => return Err(format!("repo {repo} has no owner: its history is an operator's to replace")),
        _ => {}
    }
    if m.governed {
        return Err("repo is governed: its history is not replaced".into());
    }
    if m.required_votes > 0 {
        return Err(format!("repo {repo} requires votes on its commits: its history is not replaced while any are required"));
    }
    let oid = parse_oid(commit_hex)?;
    match crate::to_git::reset_history(repo, &oid).await {
        Ok(done) => done,
        Err(f) => Err(format!("the git side did not answer ({f}); ask again: a reset it made is found made")),
    }
}

/// Turn the repo's site host on or off (docs/LARGE_SITES.md, section 1;
/// docs/TENANCY.md, "Site hosts"): a canister of the site alone, at an
/// origin of its own, which the git side creates, fills with the site it
/// serves, and alone controls. Owner or operator, on a governed repo too,
/// as for its domains: a host changes where the site is served, not what
/// (the commit the voters approved, from the root they voted for).
///
/// On, the owner pays `SITE_HOST_CYCLES` (the IC's creation fee and what
/// the host holds after), sent with the call. What the git side did not
/// keep of them is refunded: by the IC's count of what came back with
/// the answer (`Paid::kept`), not by what the answer says. A repo whose
/// host is on this side's record (site_hosts.rs) is answered from it:
/// nothing is charged and nothing sent. Off, the host's cycles come back
/// in a call of their own (`site_host_returned`), which credits the
/// owner what arrived, up to what the record says they paid in and have
/// not had back; nothing is credited by what the turn-off answers. An
/// operator's call, and an exempt repo, pay from this canister's own
/// cycles, and count nothing as paid in. The answer is the host when on.
///
/// Until 2026-12-22 both refunds were the git side's word: on, the
/// charge less the `spent` it answered; off, the `returned` it answered,
/// for a repo that might never have had a host (an audit high).
pub async fn set_site_host(repo: &str, who: &Principal, operator: bool, on: bool) -> Result<Option<Principal>, String> {
    use ic_git_types::git_side::{Paid, SITE_HOST_CYCLES};
    use ic_git_types::side::Failure;
    can_admin(repo, who, operator)?;
    if !on {
        // A read a git side from before 2026-12-22 has no method for: its
        // turn-off sent the host's cycles here with nothing to say whose
        // they were, and the owner would be credited none of them.
        if let Err(f) = crate::to_git::site_host_cycles(vec![repo.to_string()]).await {
            return Err(format!("the site host was not turned off: the git side did not answer ({f}); nothing was changed, try again"));
        }
        return match crate::to_git::set_site_host(repo, false, 0).await {
            Ok(Paid { answer: Ok(_), .. }) => {
                crate::site_hosts::turned_off(repo);
                Ok(None)
            }
            Ok(Paid { answer: Err(e), .. }) => Err(e),
            Err(f) => Err(format!("the site host could not be turned off ({f}); the git canister's get_site_host says whether it is there, and what it held is credited when it arrives")),
        };
    }
    if let Some(host) = crate::site_hosts::get(repo).and_then(|r| r.canister) {
        return Ok(Some(host));
    }
    let payer = if operator { None } else { charge_action(repo, SITE_HOST_CYCLES, "a site host")? };
    // On record before the cycles go: a creation the IC refuses sends
    // them back while this call is still out.
    if payer.is_some() {
        crate::site_hosts::paid_in(repo, SITE_HOST_CYCLES);
    }
    let give_back = |cycles: u64| {
        if payer.is_some() {
            crate::site_hosts::paid_back(repo, cycles);
        }
        refund_action(payer, cycles);
    };
    match crate::to_git::set_site_host(repo, true, SITE_HOST_CYCLES).await {
        Ok(Paid { answer, kept }) => {
            give_back(SITE_HOST_CYCLES.saturating_sub(kept));
            let c = answer?;
            if let Some(host) = c.canister {
                crate::site_hosts::turned_on(repo, host);
            }
            Ok(c.canister)
        }
        Err(Failure::NotDelivered(e)) => {
            give_back(SITE_HOST_CYCLES);
            Err(format!("the git side was not reached ({e}); nothing was charged"))
        }
        Err(Failure::Lost(e)) => Err(format!("the git side's answer was lost ({e}); the host may have been made: the git canister's get_site_host says, and set_site_host again takes it on record")),
    }
}

/// Charge the repo's owner for `bytes` the git side is about to send the
/// repo's site host (`AuthoritySide::charge_copy`): a push's base fee and
/// each byte at the price of a byte pushed (`Cover::charge`), since the
/// git canister inflates and sends every one of them, and pays the IC by
/// the byte for the call that carries it. Until 2026-12-22 a copy was
/// charged to nobody (an audit medium): a branch moved back and forth
/// between two large trees by pushes of a few bytes had the git canister
/// send a whole bundle each time, at its own cost.
///
/// The fee comes out of the owner's hourly allowance of push fees
/// (`push_fees_per_hour`), as a push's does: what a git canister that
/// asked for charges no copy made could take from a balance in an hour is
/// what it could before. One that does not fit is refused, and the git
/// side sends nothing until it does. The bytes are stored on the host,
/// not here, so they count toward no rent. `seq` is the git side's number
/// for the charge: the one last taken for the repo, asked again because
/// its answer was lost, is answered and not charged again. An exempt repo
/// pays nothing.
pub fn charge_copy(repo: &str, seq: u64, bytes: u64) -> Result<(), String> {
    use ic_git_types::git_side::MAX_COPY_CHARGE_BYTES;
    if bytes > MAX_COPY_CHARGE_BYTES {
        return Err(format!("a charge for {bytes} bytes is more than any step of a copy comes to ({MAX_COPY_CHARGE_BYTES})"));
    }
    let m = existing(repo)?;
    let key = format!("{COPY_CHARGED}{repo}");
    if crate::kv::get_json::<u64>(&key) == Some(seq) {
        return Ok(());
    }
    if let Some(owner) = paying(repo, &m)? {
        let p = pricing();
        let fee = push_cover(&p).charge(bytes, 0);
        take_push_fee(repo, &owner, &p, fee, "a copy to the site host", "this step of the copy,")?;
    }
    crate::kv::set_json(&key, &seq);
    Ok(())
}

/// The number of the last copy charge taken for each repo (`charge_copy`).
const COPY_CHARGED: &str = "tenancy:copy-charged:";

/// Name a site's own domains (docs/TENANCY.md, "Custom domains"), which
/// the git side keeps: owner or operator. Each name the list adds, one the
/// site does not hold already, is proven first (dns_proof): its DNS has a
/// TXT record at `_ic-git.<domain>` that reads the repo's name, as every
/// resolver answers it. An operator's call is proven as an owner's is.
/// Until 2026-12 a domain was the first repo's to name it.
///
/// The names proven go to the git side with the list, and a domain
/// another site holds moves to this one if it is among them: in the one
/// call, the holder losing that name and nothing else (git site.rs
/// `set_domains`). A held name not proven in this call is refused there.
/// Until 2026-12 every held name was, and a move was two calls, the
/// holder's giving the domain up and this one's naming it, with the
/// domain served nothing between them.
///
/// The owner pays a push's base fee for it, as for a push that stores
/// nothing: like a push it has the git side certify the site again, at
/// each domain, and the fee funds the git canister. The owner also pays
/// for the lookups, which this canister makes; a lookup made is paid for
/// whatever it finds, and one not made (the asking ends at the first name
/// not proven) is refunded. An operator's call, and an exempt repo, pay
/// nothing. A list longer than a site may have, or with a name that is no
/// domain, is refused here, before the fee and the call. A refusal by the
/// git side, and a call that never reached it, are refunded their fee;
/// one whose answer is lost may have been carried out, and keeps it.
///
/// Until 2026-11 the call was free and the list unbounded.
pub async fn set_site_domains(repo: &str, who: &Principal, operator: bool, domains: Vec<String>) -> Result<(), String> {
    set_site_domains_with(&crate::dns_proof::Outcalls, repo, who, operator, domains).await
}

thread_local! {
    /// The repos whose domains a call is changing. The names a list adds
    /// are proven against what the site held when it was read, so no other
    /// change of its domains may land in between (a list read before an
    /// operator cleared a domain would put it back unproven). Another
    /// site's call may still take one of its names in between, with that
    /// name's proof: the git side then refuses the list, since the name
    /// is not among those this call proved, rather than give it back
    /// unproven, whether that site still holds it or has given it up
    /// since. Heap: an upgrade ends every call.
    static DOMAINS_BUSY: std::cell::RefCell<std::collections::BTreeSet<String>> = const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}

/// A repo's turn to change its site's domains, given back when dropped.
fn domains_turn(repo: &str) -> Result<crate::turn::Keyed, String> {
    crate::turn::Keyed::take(&DOMAINS_BUSY, repo).ok_or_else(|| format!("another call is changing the domains of {repo}'s site; try again once it ends"))
}

/// May this repo's site name `d`, given whose it is now (`at`, the git
/// side's `domain_site`)? The DNS proof says who holds the domain's DNS
/// today, and that is all it says: whoever takes a domain's DNS over (at
/// its registrar, as the Curve frontend's was in 2022) can write the
/// record. So the proof alone names only a domain that is nobody's yet:
///
/// - A domain a site holds moves only to a site of the same account, in
///   the one call as before. Another account's site names it once its
///   holder has given it up (a list without it), or an operator has taken
///   it off. Until 2026-12 it moved to any site with its proof.
/// - A name under a domain a site holds (`app.example.com` under
///   `example.com`) is named only by a site of that holder's account. So
///   the holder of a domain holds every name under it, and a verifier
///   that learns such names from their hosts (docs/EXTENSION.md, zones)
///   is shown none its holder did not name. Until 2026-12 any site named
///   one with its proof.
/// - A domain above a name a site holds (`example.com` above
///   `app.example.com`) is named only by a site of that holder's account.
///   Otherwise whoever took the domain's DNS over would name it, nobody's
///   as it was, and by the rule above hold every name under it from then
///   on: the holder of `app.example.com` could name no other, nor its own
///   apex. Until 2026-12 the proof alone named it.
///
/// An operator's call may do either, as an operator may take a domain off
/// any site: the proof is still asked. A repo with no owner (an exempt
/// one) is of no account, so only an operator names a held name for it.
fn may_name(repo: &str, m: &RepoMeta, operator: bool, d: &str, at: &ic_git_types::git_side::DomainSite) -> Result<(), String> {
    if operator {
        return Ok(());
    }
    let same_account = |other: &str| other == repo || (m.owner.is_some() && meta(other).and_then(|o| o.owner) == m.owner);
    if let Some(holder) = at.repo.as_deref().filter(|h| !same_account(h)) {
        return Err(format!(
            "{d:?} is held by {holder}, a site of another account: a held domain does not move by its DNS proof alone. \
             Its holder gives it up first (a list without it), or an operator takes it off"
        ));
    }
    if let Some(above) = at.under.as_ref().filter(|u| !same_account(&u.repo)) {
        return Err(format!(
            "{d:?} is under {:?}, which {} holds, a site of another account: a name under a held domain is named only by its holder's account, or by an operator",
            above.domain, above.repo
        ));
    }
    // A git canister of before 2026-12 names none (`None`), and the rule
    // waits for one that does.
    if let Some(below) = at.below.iter().flatten().find(|b| !same_account(&b.repo)) {
        return Err(format!(
            "{d:?} is above {:?}, which {} holds, a site of another account: a domain above a held name is named only by that holder's account, or by an operator",
            below.domain, below.repo
        ));
    }
    // A full list may leave a site out, another account's among them.
    if at.below.as_ref().is_some_and(|b| b.len() >= ic_git_types::git_side::MAX_DOMAINS_BELOW) {
        return Err(format!(
            "{d:?} is above the names of {} sites or more, too many to be shown to be all of one account: an operator names it",
            ic_git_types::git_side::MAX_DOMAINS_BELOW
        ));
    }
    Ok(())
}

pub(crate) async fn set_site_domains_with<D: crate::dns_proof::Dns>(dns: &D, repo: &str, who: &Principal, operator: bool, domains: Vec<String>) -> Result<(), String> {
    use ic_git_types::git_side::{DomainSeen, MAX_SITE_DOMAINS};
    use ic_git_types::side::Failure;
    let m = can_admin(repo, who, operator)?;
    if domains.len() > MAX_SITE_DOMAINS {
        return Err(format!("a site has at most {MAX_SITE_DOMAINS} domains"));
    }
    // As the git side keeps them, by its rule.
    let mut names: Vec<String> = Vec::new();
    for d in &domains {
        let d = ic_git_types::domains::normalize(d);
        ic_git_types::domains::check(&d)?;
        if !names.contains(&d) {
            names.push(d);
        }
    }
    let _turn = domains_turn(repo)?;
    let held = match crate::to_git::site_domains(repo).await {
        Ok(Some(held)) => held,
        Ok(None) => return Err(format!("no site configured for {repo}: set_site first")),
        Err(f) => return Err(format!("the site's domains could not be read ({f}); nothing was charged, try again")),
    };
    let added: Vec<&String> = names.iter().filter(|d| !held.contains(d)).collect();
    // Whose each new name is now, before anything is charged or looked up.
    let mut seen: Vec<DomainSeen> = Vec::new();
    for d in &added {
        match crate::to_git::domain_site(d).await {
            Ok(at) => {
                may_name(repo, &m, operator, d, &at)?;
                seen.push(DomainSeen { domain: d.to_string(), at });
            }
            Err(f) => return Err(format!("whose {d} is could not be read ({f}); nothing was charged, try again")),
        }
    }
    let lookups = added.len() * dns.resolvers().len();
    let per_lookup = if lookups == 0 { 0 } else { dns.cost() };
    let fee = pricing().push_base;
    // An operator's own call is this canister's to pay for.
    let payer = if operator { None } else { paying(repo, &m)? };
    if let Some(owner) = payer {
        let lookup_fee = per_lookup.saturating_mul(lookups as u64);
        debit(&owner, fee.saturating_add(lookup_fee), "naming a site's domains")?;
    }
    let mut made = 0;
    for d in &added {
        let (n, proven) = crate::dns_proof::prove(dns, d, repo).await;
        made += n;
        if let Err(e) = proven {
            let unmade = per_lookup.saturating_mul(lookups.saturating_sub(made) as u64);
            refund_action(payer, fee.saturating_add(unmade));
            return Err(e);
        }
    }
    // The lookups were awaited, and a repo may have changed owner since:
    // this one, or one that holds a name or a domain above it. Judged
    // again as the accounts are now, in the message that sends the list;
    // that the names are still whose they were seen to be is the git
    // side's to check, in the message that changes them (`seen`).
    let still = can_admin(repo, who, operator).and_then(|m| seen.iter().try_for_each(|s| may_name(repo, &m, operator, &s.domain, &s.at)));
    if let Err(e) = still {
        refund_action(payer, fee);
        return Err(e);
    }
    let seen = (!operator).then_some(seen);
    let earned = || {
        if payer.is_some() {
            crate::funding::earn(fee);
        }
    };
    // What this call proved, by which the git side moves a name another
    // site holds; nothing else of the list is taken from anyone.
    let proven: Vec<String> = added.iter().map(|d| d.to_string()).collect();
    match crate::to_git::set_site_domains(repo, names, proven, seen).await {
        Ok(Ok(())) => {
            earned();
            Ok(())
        }
        Ok(Err(e)) => {
            refund_action(payer, fee);
            Err(e)
        }
        Err(f @ Failure::NotDelivered(_)) => {
            refund_action(payer, fee);
            Err(format!("the site's domains could not be set ({f}); nothing but the lookups was charged, try again"))
        }
        Err(f @ Failure::Lost(_)) => {
            earned();
            Err(format!("the site's domains may have been set ({f}); get_site shows them, and the fee is kept"))
        }
    }
}

/// Give back part of a `charge_action` charge. `payer` is what it returned;
/// an exempt repo (`None`) paid nothing and gets nothing.
pub fn refund_action(payer: Option<Principal>, cycles: u64) {
    if let (Some(p), true) = (payer, cycles > 0) {
        refund(&p, cycles);
    }
}

/// Rent due for `bytes` held from `from_ns` to `to_ns`.
fn rent_due(p: &Pricing, bytes: u64, from_ns: u64, to_ns: u64) -> u64 {
    if to_ns <= from_ns {
        return 0;
    }
    let elapsed = (to_ns - from_ns) as u128;
    let due = (bytes as u128) * (p.rent_per_byte_year as u128) * elapsed / YEAR_NS;
    due.min(u64::MAX as u128) as u64
}

/// How far a payment of `paid` moves a rent clock at `from_ns`, when `due`
/// is owed for the time from there to `to_ns`: the whole way when it
/// covers what is due, else the share of the time it pays for, rounded
/// down, so what is left unpaid stays owed.
fn rent_paid_to(from_ns: u64, to_ns: u64, due: u64, paid: u64) -> u64 {
    if paid >= due || to_ns <= from_ns {
        return to_ns.max(from_ns);
    }
    let elapsed = (to_ns - from_ns) as u128;
    from_ns + (elapsed * paid as u128 / due as u128) as u64
}

/// The rent a repo owes now: for the time since its rent clock, on the
/// bytes it holds. Under an hour's worth on a repo that pays its way,
/// more on one that is behind; nothing on an exempt one.
pub fn rent_owed(m: &RepoMeta) -> u64 {
    if exempt(m) {
        return 0;
    }
    rent_due(&pricing(), m.storage_bytes, m.rent_paid_to_ns, now_ns())
}

/// A repo that holds no bytes owes no rent, and the rent tick leaves it
/// alone (`charge_rent_page`), its clock where it was. So the clock starts
/// when the first bytes arrive: they are owed for from now, not from the
/// last tick that moved it.
fn first_bytes(m: &mut RepoMeta) {
    if m.storage_bytes == 0 {
        m.rent_paid_to_ns = m.rent_paid_to_ns.max(now_ns());
    }
}

/// The repos one message of the rent tick settles. A repo is a record
/// decoded, and for one that owes, an account and a record written: a
/// few hundred thousand instructions, so a page is well inside a message
/// whatever the table holds.
pub const RENT_PAGE: usize = 500;

/// Where the rent tick is in the table: the last repo it settled, kept
/// between its messages. None between ticks.
const RENT_CURSOR: &str = "tenancy:rent-cursor";

thread_local! {
    static RENT_TICK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Settle rent on every tenant repo, a page a message (`RENT_PAGE`), with
/// a message boundary between pages. Until 2026-12 one message decoded
/// and rewrote every repo, every hour: past some hundred thousand repos,
/// which cost their makers a creation fee each and nothing after, that
/// message would have passed its instruction limit and trapped at every
/// tick, and the funding after it with it. One tick at a time; a tick
/// that ends early (a refused boundary, an upgrade) is taken up where it
/// stopped by the next. Returns (repos charged, cycles collected).
pub async fn charge_rent() -> (u32, u64) {
    let Some(_tick) = crate::turn::Flag::take(&RENT_TICK) else { return (0, 0) };
    let (mut charged, mut collected) = (0u32, 0u64);
    loop {
        let after: Option<String> = crate::kv::get_json(RENT_CURSOR);
        let (next, c, got) = charge_rent_page(after.as_deref(), RENT_PAGE);
        charged += c;
        collected = collected.saturating_add(got);
        match next {
            Some(last) => crate::kv::set_json(RENT_CURSOR, &last),
            None => {
                crate::kv::remove(RENT_CURSOR);
                break;
            }
        }
        if crate::deploy::commit_point().await.is_err() {
            break;
        }
    }
    // A repo that fell behind, or caught up, has its push policy marked:
    // the git side refuses its pushes, or takes them again.
    crate::mirrors::flush_soon();
    (charged, collected)
}

/// `charge_rent` in one message, for a table known to be small (tests).
pub fn charge_rent_all() -> (u32, u64) {
    let (mut after, mut charged, mut collected) = (None::<String>, 0u32, 0u64);
    loop {
        let (next, c, got) = charge_rent_page(after.as_deref(), RENT_PAGE);
        charged += c;
        collected = collected.saturating_add(got);
        match next {
            Some(last) => after = Some(last),
            None => break,
        }
    }
    crate::mirrors::flush_soon();
    (charged, collected)
}

/// Settle rent on the repos after `after`, at most `limit`, up to now:
/// the last one settled where there may be more, the repos charged and
/// the cycles collected. An owner who cannot cover it
/// pays what they have and the repo goes delinquent, and its rent clock
/// moves only as far as that payment reaches: the rest stays owed, grows
/// with the time the bytes are held, and is taken by the tick after a
/// deposit, which clears the repo once it is paid in full. Until 2026-11
/// the clock moved to now whatever was paid, so what a delinquent repo
/// did not pay was forgiven, and any deposit cleared it.
///
/// A repo that holds no bytes and is not behind owes nothing and has
/// nothing to change: it is read and not written (`first_bytes` starts
/// its clock). Until 2026-12 every repo's record was rewritten at every
/// tick, to move a clock nothing was owed on.
fn charge_rent_page(after: Option<&str>, limit: usize) -> (Option<String>, u32, u64) {
    let p = pricing();
    let now = now_ns();
    let mut charged = 0u32;
    let mut collected = 0u64;
    let (page, next) = crate::records::repo_meta_page::<RepoMeta>(after, limit);
    for (name, mut m) in page {
        if exempt(&m) {
            // Keep the rent clock running, so an owner who stops being an
            // operator pays from then on, not back to the repo's creation.
            if m.rent_paid_to_ns < now {
                m.rent_paid_to_ns = now;
                save_counts(&name, &m);
            }
            continue;
        }
        if m.storage_bytes == 0 && !m.delinquent {
            continue;
        }
        let owner = m.owner.expect("non-exempt repo has an owner");
        // The page's record is the stored one: nothing here waits, and
        // only this loop writes it. Its push policy says whether the repo
        // is behind, so a record that changes that is saved over this
        // one; any other changed its clock alone.
        let was = m.clone();
        let save = |m: &RepoMeta| {
            if m.delinquent == was.delinquent {
                save_counts(&name, m);
            } else {
                save_meta_over(&name, Some(&was), m);
            }
        };
        let due = rent_due(&p, m.storage_bytes, m.rent_paid_to_ns, now);
        if due > 0 {
            let account = account(&owner);
            let have = account.balance;
            if have >= due {
                let _ = debit_account(&owner, account, due, "rent");
                collected = collected.saturating_add(due);
                m.delinquent = false;
            } else {
                if have > 0 {
                    let _ = debit_account(&owner, account, have, "rent (partial)");
                    collected = collected.saturating_add(have);
                }
                m.delinquent = true;
                // The clock stops where the payment does.
                m.rent_paid_to_ns = rent_paid_to(m.rent_paid_to_ns, now, due, have);
                charged += 1;
                save(&m);
                continue;
            }
            charged += 1;
        } else {
            // Nothing is owed: no bytes, or no time. A repo behind on
            // rent that owes none is behind no longer.
            m.delinquent = false;
        }
        m.rent_paid_to_ns = now;
        save(&m);
    }
    // Rent is for the bytes the git canister holds: it funds the git
    // canister.
    crate::funding::earn(collected);
    (next, charged, collected)
}

/// Public view of a repo's tenancy state.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct RepoInfo {
    pub owner: Option<Principal>,
    pub members: Vec<Member>,
    pub storage_bytes: u64,
    pub delinquent: bool,
    pub required_votes: u32,
    pub app_canister: Option<Principal>,
    pub exempt: bool,
    pub require_signed_push: bool,
    pub governed: bool,
    pub pending_owner: Option<Principal>,
    /// `rent_owed`: what the next rent tick will ask for, and on a
    /// delinquent repo what a deposit has to cover to clear it.
    pub rent_owed: u64,
}

pub fn repo_info(repo: &str) -> Option<RepoInfo> {
    let m = existing(repo).ok()?;
    Some(RepoInfo {
        exempt: exempt(&m),
        rent_owed: rent_owed(&m),
        owner: m.owner,
        members: m.members,
        storage_bytes: m.storage_bytes,
        delinquent: m.delinquent,
        required_votes: m.required_votes,
        app_canister: m.app_canister,
        require_signed_push: m.require_signed_push,
        governed: m.governed,
        pending_owner: m.pending_owner,
    })
}

/// Whether the repo is governed (govern_app_canister).
pub fn is_governed(repo: &str) -> bool {
    meta(repo).is_some_and(|m| m.governed)
}

/// May `repo`'s deploy install into `target`, a canister with these
/// controllers? This canister is a controller of every repo's app canister
/// (the only one, of a governed repo's), so the management canister would
/// take an install into any of them from any repo's deploy: the config
/// names a canister, and nothing in it says whose. Three rules, in order:
///
/// - The repo's own app canister: yes.
/// - Another repo's app canister: no, whoever owns either repo. Not left
///   to the next rule, which an ownerless repo has no owner for, and
///   which would let one owner's repo into their other repo's governed
///   canister. A walk of the repos, made only for a target that is not
///   the repo's app canister, which the console never sets.
/// - Any other canister: only if the repo's owner is one of its
///   controllers -- the owner made this canister a controller of it, as
///   the deploy needs, and could install into it without us. An ownerless
///   repo (from before tenancy) is the operators' to configure, and they
///   answer for its target.
///
/// Asked with the controllers the IC reported in the same message that
/// sends the install (deploy.rs `install`), not when the config is set: a
/// canister's id can be named before the canister is made.
pub fn may_install(repo: &str, target: &Principal, controllers: &[Principal]) -> Result<(), String> {
    let m = existing(repo)?;
    if m.app_canister.as_ref() == Some(target) {
        return Ok(());
    }
    // By the index, and by the record it names: an entry is no holder
    // unless the repo's record says so now.
    let holds = |holder: &String| meta(holder).is_some_and(|other| other.app_canister.as_ref() == Some(target));
    if let Some(holder) = app_holder(target).filter(holds) {
        return Err(format!("refused: {target} is {holder}'s app canister, and only {holder}'s deploy installs into it, not {repo}'s"));
    }
    match m.owner {
        None => Ok(()),
        Some(owner) if controllers.contains(&owner) => Ok(()),
        Some(owner) => Err(format!(
            "refused: {repo}'s owner ({owner}) is not a controller of {target}; \
             a repo deploys into its own app canister or into a canister its owner controls"
        )),
    }
}

/// Whether an install into `target` is an install into the repo's governed
/// app canister -- what the deploy queue records as `<repo>#app`. A governed
/// repo whose deploy config points elsewhere installs nothing into the
/// governed canister, so there is nothing to record.
pub fn governed_target(repo: &str, target: &str) -> bool {
    meta(repo).is_some_and(|m| m.governed && m.app_canister.is_some_and(|c| c.to_text() == target))
}

/// Turn required signed pushes on or off (owner or operator).
pub async fn set_require_signed_push(repo: &str, who: &Principal, operator: bool, on: bool) -> Result<(), String> {
    let mut m = can_admin(repo, who, operator)?;
    m.require_signed_push = on;
    save_meta(repo, &m);
    crate::mirrors::flush(repo).await;
    Ok(())
}

/// Record the repo's app canister, once. Two creations can race, each
/// awaiting the management canister: the second must not replace the
/// first, or a repo governed meanwhile would name a canister its owner
/// still controls, with this canister's lock on the first one.
pub fn set_app_canister(repo: &str, canister: Principal) -> Result<(), String> {
    let mut m = existing(repo)?;
    if let Some(existing) = m.app_canister {
        return Err(format!("repo {repo} already has an app canister: {existing}"));
    }
    m.app_canister = Some(canister);
    save_meta(repo, &m);
    Ok(())
}

/// Repos whose owner changed and whose app canister's controllers have not
/// yet followed (`apps::settle_app_controllers`).
const APP_HANDOVER: &str = "tenancy:app-handover:";

fn app_handover_key(repo: &str) -> String {
    format!("{APP_HANDOVER}{repo}")
}

/// The owner of `m` is new: its app canister, if it has one this canister
/// does not hold alone, owes its controllers to them.
fn owe_app_handover(repo: &str, m: &RepoMeta) {
    if m.app_canister.is_some() && !m.governed {
        crate::kv::set_json(&app_handover_key(repo), &true);
    }
}

/// The repo's app canister was made with `owner` as a controller: if the
/// repo changed owner while it was being made, its controllers are owed to
/// the one who owns it now.
pub fn app_made_for(repo: &str, owner: Principal) {
    if let Some(m) = meta(repo) {
        if m.owner.is_some_and(|o| o != owner) {
            owe_app_handover(repo, &m);
        }
    }
}

/// The app canister and the owner its controllers are owed to, if the repo
/// changed owner and they have not followed. None for a governed repo,
/// whose canister's only controller is this one whoever owns the repo.
pub fn app_handover_owed(repo: &str) -> Option<(Principal, Principal)> {
    if !crate::kv::get_json::<bool>(&app_handover_key(repo)).unwrap_or(false) {
        return None;
    }
    let m = meta(repo)?;
    if m.governed {
        return None;
    }
    Some((m.app_canister?, m.owner?))
}

/// The app canister's controllers were set to `owner` and this canister:
/// owed no more if `owner` still owns the repo. If it changed owner again
/// while the call was out, owed again, whatever the later owner's own call
/// cleared: that one may have landed first, and this one replaced it.
pub fn app_handover_done(repo: &str, app: Principal, owner: Principal) {
    let Some(m) = meta(repo) else { return };
    if m.app_canister != Some(app) {
        return;
    }
    if m.owner == Some(owner) {
        crate::kv::remove(&app_handover_key(repo));
    } else {
        owe_app_handover(repo, &m);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::set_test_now;
    use crate::store;

    fn p(n: u8) -> Principal {
        Principal::from_slice(&[n; 8])
    }

    /// What a repo deploys to the EVM chain is a change the voters can
    /// make: checked as the owner's own setting is, before any ballot, and
    /// handed to the caller to apply once it has its votes.
    #[test]
    fn the_evm_deploy_config_is_a_policy_change() {
        let alice = p(181);
        credit(&alice, 10_000_000_000);
        create_repo("t-evm-vote", &alice, false).unwrap();
        set_required_votes("t-evm-vote", &alice, false, 1).unwrap();
        let change = |path: &str, gas: u64| PolicyChange::EvmDeploy { source_path: path.into(), gas_limit: gas };
        crate::evm::set_config("aaaaa-aa".into(), "key".into(), 11155111, Vec::new()).unwrap();
        for (bad, why) in [(change("token.sol", 3_000_000), ".hex"), (change("token.hex", 1), "53k floor"), (change("token.hex", u64::MAX), "above the")] {
            let e = propose_policy_change("t-evm-vote", &alice, bad, Vote::Approve, None).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        assert!(proposals("t-evm-vote").is_empty());
        let good = change("token.hex", 3_000_000);
        assert_eq!(good.describe(), "deploy token.hex to the EVM chain with a gas limit of 3000000");
        let (t, apply) = propose_policy_change("t-evm-vote", &alice, good.clone(), Vote::Approve, None).unwrap();
        assert!(t.reached);
        assert_eq!(apply, Some(good));
    }

    /// This canister controls every app canister, so the management
    /// canister would install into any of them for any repo's deploy.
    #[test]
    fn a_repo_installs_into_its_own_app_canister_or_one_its_owner_controls() {
        let (alice, mallory, me) = (p(71), p(72), p(73));
        let (alices_app, mallorys_app, alices_own) = (p(74), p(75), p(76));
        for who in [&alice, &mallory] {
            credit(who, 10_000_000_000);
        }
        create_repo("t-victim", &alice, false).unwrap();
        create_repo("t-attacker", &mallory, false).unwrap();
        set_app_canister("t-victim", alices_app).unwrap();
        set_app_canister("t-attacker", mallorys_app).unwrap();

        // The repo's own app canister: as made (its owner and this
        // canister), and governed (this canister alone).
        assert!(may_install("t-victim", &alices_app, &[alice, me]).is_ok());
        assert!(may_install("t-victim", &alices_app, &[me]).is_ok());
        // A canister of the owner's, with this canister added to it.
        assert!(may_install("t-victim", &alices_own, &[alice, me]).is_ok());

        // Another repo's app canister, governed or not: named in the
        // attacker's own deploy config, which any principal may be.
        for controllers in [vec![alice, me], vec![me]] {
            let e = may_install("t-attacker", &alices_app, &controllers).unwrap_err();
            assert!(e.starts_with("refused: ") && e.contains("is t-victim's app canister"), "{e}");
        }
        // Any other canister this one controls and the owner does not.
        let e = may_install("t-attacker", &alices_own, &[alice, me]).unwrap_err();
        assert!(e.contains(&mallory.to_text()) && e.contains("is not a controller"), "{e}");
        assert!(may_install("t-attacker", &p(77), &[]).is_err());

        // The repo handed to the victim and taken by them: its owner now
        // controls the victim's app canister, and that is not what lets
        // a repo in.
        transfer_repo("t-attacker", &mallory, false, alice).unwrap();
        let e = may_install("t-attacker", &alices_app, &[alice, me]).unwrap_err();
        assert!(e.contains("is t-victim's app canister"), "{e}");
        // What follows the owner does: the new owner's other canisters
        // and no longer the old one's; the repo's own app canister still.
        assert!(may_install("t-attacker", &alices_own, &[alice, me]).is_ok());

        // The indexes these read are what a walk of every record finds,
        // as people join and leave, and for repos made before them.
        let walked = |who: &Principal| -> Vec<String> {
            crate::records::repo_meta_all::<RepoMeta>().into_iter().filter(|(_, m)| people(m).contains(who)).map(|(name, _)| name).collect()
        };
        let same = |what: &str| {
            for who in [&alice, &mallory, &me] {
                assert_eq!(repos_of(who), walked(who), "{what}: {who}");
            }
        };
        same("after a transfer");
        assert!(repos_of(&alice).contains(&"t-victim".to_string()) && repos_of(&me).is_empty());
        add_member("t-victim", &alice, false, me, Role::Writer).unwrap();
        same("a member added");
        assert_eq!(repos_of(&me), ["t-victim"]);
        remove_member("t-victim", &alice, false, me).unwrap();
        same("and removed");
        assert!(repos_of(&me).is_empty());
        for key in crate::kv::keys_with_prefix(PEOPLE).into_iter().chain(crate::kv::keys_with_prefix(APPS)) {
            crate::kv::remove(&key);
        }
        crate::kv::remove(PEOPLE_INDEXED);
        // Not indexed, a read walks the records and writes nothing, as a
        // query must; the upgrade indexes.
        same("before they are indexed");
        assert!(crate::kv::get_json::<bool>(PEOPLE_INDEXED).is_none() && crate::kv::keys_with_prefix(PEOPLE).is_empty());
        index_people_once();
        assert!(!crate::kv::keys_with_prefix(PEOPLE).is_empty());
        same("indexed again from the records");
        assert_eq!(app_holder(&alices_app).as_deref(), Some("t-victim"));
        // An entry whose repo no longer names the canister holds nothing.
        crate::kv::set_json(&app_key(&p(78)), &"t-victim");
        assert!(may_install("t-attacker", &p(78), &[alice, me]).is_ok());
        assert!(may_install("t-attacker", &p(78), &[mallory, me]).is_err());
        assert!(may_install("t-attacker", &mallorys_app, &[mallory, me]).is_ok());

        // An ownerless repo is the operators' to configure, and is no way
        // into another repo's app canister either.
        test_repo("t-legacy");
        assert!(may_install("t-legacy", &p(79), &[me]).is_ok());
        let e = may_install("t-legacy", &alices_app, &[me]).unwrap_err();
        assert!(e.contains("is t-victim's app canister"), "{e}");
        assert!(may_install("t-none", &alices_app, &[alice, me]).is_err());
    }

    // The flows that await the git side, driven to completion: in one
    // canister every answer is ready at once. These shadow the module's
    // async functions for the tests below, which read as the calls they
    // make.
    fn run<F: std::future::Future>(f: F) -> F::Output {
        futures::executor::block_on(f)
    }

    fn create_repo(name: &str, who: &Principal, operator: bool) -> Result<(), String> {
        run(super::create_repo(name, who, operator))
    }

    fn add_member(repo: &str, who: &Principal, operator: bool, target: Principal, role: Role) -> Result<Vec<Member>, String> {
        run(super::add_member(repo, who, operator, target, role))
    }

    fn remove_member(repo: &str, who: &Principal, operator: bool, target: Principal) -> Result<Vec<Member>, String> {
        run(super::remove_member(repo, who, operator, target))
    }

    /// An offer and its acceptance: what a transfer was before it asked.
    fn transfer_repo(repo: &str, who: &Principal, operator: bool, new_owner: Principal) -> Result<(), String> {
        run(super::transfer_repo(repo, who, operator, new_owner))?;
        if new_owner == *who {
            return Ok(());
        }
        run(super::accept_transfer(repo, &new_owner))
    }

    fn set_required_votes(repo: &str, who: &Principal, operator: bool, k: u32) -> Result<(), String> {
        run(super::set_required_votes(repo, who, operator, k))
    }

    fn set_require_signed_push(repo: &str, who: &Principal, operator: bool, on: bool) -> Result<(), String> {
        run(super::set_require_signed_push(repo, who, operator, on))
    }

    fn cast_ballot(repo: &str, who: &Principal, commit_hex: &str, decision: Vote, reason: Option<String>) -> Result<Tally, String> {
        run(super::cast_ballot(repo, who, commit_hex, decision, reason)).map(|c| c.tally)
    }

    fn vote(repo: &str, who: &Principal, commit_hex: &str, approve: bool) -> Result<Tally, String> {
        run(super::vote(repo, who, commit_hex, approve)).map(|c| c.tally)
    }

    fn propose_policy_change(repo: &str, who: &Principal, change: PolicyChange, decision: Vote, reason: Option<String>) -> Result<(Tally, Option<PolicyChange>), String> {
        run(super::propose_policy_change(repo, who, change, decision, reason))
    }

    fn set_site(repo: &str, who: &Principal, operator: bool, root: &str) -> Result<(), String> {
        run(super::set_site(repo, who, operator, root.into()))
    }

    /// A ballot as the endpoint casts it: a site root it reaches is then
    /// applied at the git side.
    fn propose_site(repo: &str, who: &Principal, root: &str) -> Result<Tally, String> {
        let (t, apply) = propose_policy_change(repo, who, PolicyChange::SiteRoot { root: root.into() }, Vote::Approve, None)?;
        if let Some(c) = apply {
            run(super::apply_site_root(repo, &c))?;
        }
        Ok(t)
    }

    fn site_root(repo: &str) -> Option<String> {
        ic_git_git::site::get_config(repo).map(|c| c.root)
    }


    /// (approvals, required) of a successful vote.
    fn counts(t: Result<Tally, String>) -> (u32, u32) {
        let t = t.unwrap();
        (t.approvals, t.required)
    }

    #[test]
    fn create_requires_identity_and_fee() {
        let alice = p(1);
        assert!(create_repo("t-anon", &Principal::anonymous(), false).is_err());
        // No balance: refused, and the repo does not exist afterwards.
        assert!(create_repo("t-poor", &alice, false).unwrap_err().contains("insufficient"));
        assert!(!store::repo_exists("t-poor"));
        credit(&alice, pricing().create_repo);
        create_repo("t-ok", &alice, false).unwrap();
        assert_eq!(balance(&alice), 0);
        let m = meta("t-ok").unwrap();
        assert_eq!(m.owner, Some(alice));
        assert!(!super::exempt(&m));
        // Operators pay nothing and still own what they create.
        let op = p(9);
        create_repo("t-op", &op, true).unwrap();
        assert_eq!(meta("t-op").unwrap().owner, Some(op));
        // A name store refuses (bad, or a taken label) costs nothing.
        credit(&alice, pricing().create_repo);
        for refused in [".dot", "T_OK", "_"] {
            assert!(create_repo(refused, &alice, false).is_err(), "{refused}");
            assert_eq!(balance(&alice), pricing().create_repo, "{refused}");
        }
    }

    #[test]
    fn roles_gate_write_admin_and_vote() {
        let (alice, bob, carol, dave) = (p(11), p(12), p(13), p(14));
        credit(&alice, 10_000_000_000);
        create_repo("t-roles", &alice, false).unwrap();
        // Strangers can do nothing.
        assert!(crate::mirror::may_write("t-roles", &bob, false).is_err());
        assert!(can_admin("t-roles", &bob, false).is_err());
        assert!(can_vote("t-roles", &bob).is_err());
        // Only the owner (or an operator) adds members.
        assert!(add_member("t-roles", &bob, false, carol, Role::Writer).is_err());
        add_member("t-roles", &alice, false, bob, Role::Writer).unwrap();
        add_member("t-roles", &alice, false, carol, Role::Voter).unwrap();
        assert!(crate::mirror::may_write("t-roles", &bob, false).is_ok());
        assert!(can_admin("t-roles", &bob, false).is_err());
        assert!(can_vote("t-roles", &bob).is_err());
        assert!(can_vote("t-roles", &carol).is_ok());
        assert!(crate::mirror::may_write("t-roles", &carol, false).is_err());
        // An operator can act on anyone's repo.
        assert!(can_admin("t-roles", &dave, true).is_ok());
        // Re-adding changes the role rather than duplicating.
        let members = add_member("t-roles", &alice, false, bob, Role::Voter).unwrap();
        assert_eq!(members.iter().filter(|m| m.principal == bob).count(), 1);
        assert!(can_vote("t-roles", &bob).is_ok());
        remove_member("t-roles", &alice, false, bob).unwrap();
        assert!(remove_member("t-roles", &alice, false, bob).is_err());
        // Each role's list has an end of its own: writers fill only the
        // writers' places, so the owner, who manages writers alone even on
        // a governed repo, cannot fill the voters' and keep a vote from
        // adding one. A member moves to a role that has a place.
        let extra = |i: usize| Principal::from_slice(&[200, i as u8]);
        for i in 0..MAX_MEMBERS {
            add_member("t-roles", &alice, false, extra(i), Role::Writer).unwrap();
        }
        let e = add_member("t-roles", &alice, false, bob, Role::Writer).unwrap_err();
        assert!(e.contains("at most 32 writers"), "{e}");
        add_member("t-roles", &alice, false, bob, Role::Voter).unwrap();
        add_member("t-roles", &alice, false, extra(0), Role::Voter).unwrap();
        add_member("t-roles", &alice, false, dave, Role::Writer).unwrap();
        for i in 1..=MAX_MEMBERS {
            let voter = Principal::from_slice(&[201, i as u8]);
            let r = add_member("t-roles", &alice, false, voter, Role::Voter);
            if i <= MAX_MEMBERS - 3 {
                r.unwrap();
            } else {
                assert!(r.unwrap_err().contains("at most 32 voters"));
            }
        }
        let e = add_member("t-roles", &alice, false, dave, Role::Voter).unwrap_err();
        assert!(e.contains("at most 32 voters"), "a writer moves to a role that has a place: {e}");
        for i in 1..=MAX_MEMBERS - 3 {
            remove_member("t-roles", &alice, false, Principal::from_slice(&[201, i as u8])).unwrap();
        }
        for i in 0..MAX_MEMBERS {
            remove_member("t-roles", &alice, false, extra(i)).unwrap();
        }
        remove_member("t-roles", &alice, false, bob).unwrap();
        remove_member("t-roles", &alice, false, dave).unwrap();
        // Transfer: the new owner pays and loses any member row.
        add_member("t-roles", &alice, false, dave, Role::Writer).unwrap();
        transfer_repo("t-roles", &alice, false, dave).unwrap();
        let m = meta("t-roles").unwrap();
        assert_eq!(m.owner, Some(dave));
        assert!(m.members.iter().all(|x| x.principal != dave));
        assert!(can_admin("t-roles", &alice, false).is_err());
    }

    /// Owning a repo is paying for it: nobody is made an owner unasked.
    #[test]
    fn a_transfer_is_an_offer_until_the_new_owner_takes_it() {
        let (alice, bob, carol, op) = (p(141), p(142), p(143), p(144));
        credit(&alice, pricing().create_repo);
        create_repo("t-offer", &alice, false).unwrap();
        add_member("t-offer", &alice, false, bob, Role::Writer).unwrap();

        // The offer moves nothing: alice owns, pays and administers; bob
        // is the writer he was and no admin.
        run(super::transfer_repo("t-offer", &alice, false, bob)).unwrap();
        let m = meta("t-offer").unwrap();
        assert_eq!((m.owner, m.pending_owner), (Some(alice), Some(bob)));
        assert!(has_role(&m, &bob, Role::Writer));
        assert!(can_admin("t-offer", &bob, false).is_err());
        assert_eq!(repo_info("t-offer").unwrap().pending_owner, Some(bob));

        // Only the one it was made to takes it; a new offer replaces it.
        let e = run(accept_transfer("t-offer", &carol)).unwrap_err();
        assert!(e.contains("is not offered to"), "{e}");
        assert!(run(accept_transfer("t-offer", &alice)).is_err());
        run(super::transfer_repo("t-offer", &alice, false, carol)).unwrap();
        assert!(run(accept_transfer("t-offer", &bob)).is_err());

        // Withdrawn by the owner, by naming themself, or declined by the
        // one it was made to; not by anyone else.
        assert!(run(cancel_transfer("t-offer", &bob, false)).is_err());
        run(cancel_transfer("t-offer", &alice, false)).unwrap();
        assert!(run(accept_transfer("t-offer", &carol)).is_err());
        assert!(run(cancel_transfer("t-offer", &alice, false)).unwrap_err().contains("not offered to anyone"));
        run(super::transfer_repo("t-offer", &alice, false, carol)).unwrap();
        run(super::transfer_repo("t-offer", &alice, false, alice)).unwrap();
        assert_eq!(meta("t-offer").unwrap().pending_owner, None);
        run(super::transfer_repo("t-offer", &alice, false, carol)).unwrap();
        run(cancel_transfer("t-offer", &carol, false)).unwrap();
        assert_eq!(meta("t-offer").unwrap().pending_owner, None);
        assert!(run(super::transfer_repo("t-offer", &alice, false, Principal::anonymous())).is_err());

        // Governing withdraws an offer the owner made alone: a governed
        // repo's owner changes by the voters' offer and no other.
        add_member("t-offer", &alice, false, carol, Role::Voter).unwrap();
        set_required_votes("t-offer", &alice, false, 1).unwrap();
        set_app_canister("t-offer", p(145)).unwrap();
        run(super::transfer_repo("t-offer", &alice, false, bob)).unwrap();
        mark_governed("t-offer", &alice).unwrap();
        assert_eq!(meta("t-offer").unwrap().pending_owner, None);
        assert!(run(accept_transfer("t-offer", &bob)).unwrap_err().contains("is not offered to"));
        unmark_governed("t-offer");
        remove_member("t-offer", &alice, false, carol).unwrap();
        set_required_votes("t-offer", &alice, false, 0).unwrap();

        // Taken: the new owner pays and administers, their member row is
        // gone, and the offer with it.
        run(super::transfer_repo("t-offer", &alice, false, bob)).unwrap();
        run(accept_transfer("t-offer", &bob)).unwrap();
        let m = meta("t-offer").unwrap();
        assert_eq!((m.owner, m.pending_owner), (Some(bob), None));
        assert!(m.members.is_empty());
        assert!(can_admin("t-offer", &alice, false).is_err());

        // An operator is asked like anyone: handed a repo, it is not
        // theirs (nor exempt) until they take it. One who names themself
        // has agreed by calling.
        set_test_controller(op, true);
        run(super::transfer_repo("t-offer", &bob, false, op)).unwrap();
        assert!(!repo_info("t-offer").unwrap().exempt);
        run(cancel_transfer("t-offer", &op, true)).unwrap();
        run(super::transfer_repo("t-offer", &op, true, op)).unwrap();
        assert_eq!(meta("t-offer").unwrap().owner, Some(op));
        assert!(repo_info("t-offer").unwrap().exempt);
        set_test_controller(op, false);
    }

    /// A change of owner owes the app canister's controllers to the new
    /// owner, in the previous one's place, until the management canister
    /// has taken them (apps::settle_app_controllers). Until 2026-12 the
    /// previous owner stayed a controller, able to install into the
    /// backend the repo deploys or delete it, and the new owner was none.
    #[test]
    fn a_new_owner_takes_the_previous_ones_place_on_the_app_canister() {
        let (alice, bob, carol, op, app) = (p(151), p(152), p(153), p(154), p(155));
        credit(&alice, pricing().create_repo);
        create_repo("t-handover", &alice, false).unwrap();
        // Without an app canister there is nothing to hand over.
        run(super::transfer_repo("t-handover", &alice, false, bob)).unwrap();
        run(accept_transfer("t-handover", &bob)).unwrap();
        assert_eq!(app_handover_owed("t-handover"), None);

        // Recorded once: a second creation that lands later does not
        // replace the first.
        set_app_canister("t-handover", app).unwrap();
        let e = set_app_canister("t-handover", p(156)).unwrap_err();
        assert!(e.contains("already has an app canister"), "{e}");
        assert_eq!(meta("t-handover").unwrap().app_canister, Some(app));

        // An offer owes nothing; taking it does.
        run(super::transfer_repo("t-handover", &bob, false, carol)).unwrap();
        assert_eq!(app_handover_owed("t-handover"), None);
        run(accept_transfer("t-handover", &carol)).unwrap();
        assert_eq!(app_handover_owed("t-handover"), Some((app, carol)));
        // Until it is done the new owner may ask again, and nobody else;
        // and the repo is not governed over it.
        run(accept_transfer("t-handover", &carol)).unwrap();
        assert!(run(accept_transfer("t-handover", &bob)).unwrap_err().contains("is not offered to"));
        set_required_votes("t-handover", &carol, false, 1).unwrap();
        let e = mark_governed("t-handover", &carol).unwrap_err();
        assert!(e.contains("have not yet followed"), "{e}");
        app_handover_done("t-handover", app, carol);
        assert_eq!(app_handover_owed("t-handover"), None);
        assert!(run(accept_transfer("t-handover", &carol)).unwrap_err().contains("is not offered to"));

        // Two changes of owner, their calls landing in either order: the
        // earlier owner's call, landing last, leaves it owed again.
        run(super::transfer_repo("t-handover", &carol, false, bob)).unwrap();
        run(accept_transfer("t-handover", &bob)).unwrap();
        app_handover_done("t-handover", app, bob);
        assert_eq!(app_handover_owed("t-handover"), None);
        app_handover_done("t-handover", app, carol);
        assert_eq!(app_handover_owed("t-handover"), Some((app, bob)));
        app_handover_done("t-handover", app, bob);
        assert_eq!(app_handover_owed("t-handover"), None);

        // A canister made while the repo changed owner is owed to the one
        // who owns it now; one made for them owes nothing.
        app_made_for("t-handover", bob);
        assert_eq!(app_handover_owed("t-handover"), None);
        app_made_for("t-handover", alice);
        assert_eq!(app_handover_owed("t-handover"), Some((app, bob)));
        app_handover_done("t-handover", app, bob);

        // An operator taking the repo over owes it too.
        set_test_controller(op, true);
        run(super::transfer_repo("t-handover", &op, true, op)).unwrap();
        assert_eq!(app_handover_owed("t-handover"), Some((app, op)));
        app_handover_done("t-handover", app, op);
        set_test_controller(op, false);

        // Governed, the canister's only controller is this one whoever
        // owns the repo: nothing is owed.
        mark_governed("t-handover", &op).unwrap();
        app_made_for("t-handover", alice);
        assert_eq!(app_handover_owed("t-handover"), None);
    }

    /// The rent tick in pages settles what one pass over the table did,
    /// whatever the page: every repo once, in pages that end where the
    /// next begins. And a repo with no bytes is read, not written: its
    /// clock starts with its first bytes.
    #[test]
    fn the_rent_tick_in_pages_settles_every_repo_once() {
        let owner = p(221);
        let pr = pricing();
        credit(&owner, 10 * pr.create_repo + 1_000_000_000_000);
        let names: Vec<String> = (0..7).map(|i| format!("t-page-{i}")).collect();
        for n in &names {
            create_repo(n, &owner, false).unwrap();
        }
        // Three hold bytes, four hold none.
        for n in &names[..3] {
            charge_push(n, 1_000_000).unwrap();
        }
        let made = meta(&names[5]).unwrap().rent_paid_to_ns;
        set_test_now(now_ns() + YEAR_NS as u64);
        let due = rent_due(&pr, 1_000_000, meta(&names[0]).unwrap().rent_paid_to_ns, now_ns());
        assert!(due > 0);
        let before = balance(&owner);
        // Pages of two.
        let (mut after, mut pages, mut seen) = (None::<String>, 0, 0);
        loop {
            let (page, _) = crate::records::repo_meta_page::<RepoMeta>(after.as_deref(), 2);
            seen += page.iter().filter(|(n, _)| names.contains(n)).count();
            let (next, _, _) = charge_rent_page(after.as_deref(), 2);
            pages += 1;
            match next {
                Some(last) => after = Some(last),
                None => break,
            }
        }
        assert!(pages >= 4 && seen == 7, "{pages} pages met {seen} of the seven");
        assert_eq!(balance(&owner), before - 3 * due, "each repo with bytes charged once");
        for n in &names[..3] {
            assert_eq!(meta(n).unwrap().rent_paid_to_ns, now_ns());
        }
        assert_eq!(meta(&names[5]).unwrap().rent_paid_to_ns, made, "a repo with no bytes is not written");
        // Its first bytes start its clock: a year held empty is owed nothing.
        charge_push(&names[5], 1_000_000).unwrap();
        assert_eq!(meta(&names[5]).unwrap().rent_paid_to_ns, now_ns());
        let before = balance(&owner);
        charge_rent_all();
        assert_eq!(balance(&owner), before, "nothing is owed yet, by any of them");
    }

    /// A label's holder is read off the index, which the first ask fills
    /// with the repos made before it; a repo made since is in it from its
    /// first record.
    #[test]
    fn a_labels_holder_is_read_off_the_index() {
        let owner = p(222);
        credit(&owner, 10 * pricing().create_repo);
        create_repo("t-label-old", &owner, false).unwrap();
        let old = meta("t-label-old").unwrap().label.unwrap();
        // As a canister upgraded to the index has it: the repo, no entry.
        crate::kv::remove(&label_key(&old));
        crate::kv::remove(LABELS_INDEXED);
        assert_eq!(label_holder(&old).as_deref(), Some("t-label-old"), "indexed by the first ask");
        assert!(crate::kv::get_json::<bool>(LABELS_INDEXED).is_some());
        create_repo("t-label-new", &owner, false).unwrap();
        let new = meta("t-label-new").unwrap().label.unwrap();
        assert_eq!(crate::kv::get_json::<String>(&label_key(&new)).as_deref(), Some("t-label-new"));
        assert_eq!(label_holder(&new).as_deref(), Some("t-label-new"));
        assert_eq!(label_holder("no-such-label"), None);
        assert!(create_repo("t-label-new", &owner, false).is_err());
    }

    #[test]
    fn push_fee_storage_and_rent() {
        let alice = p(21);
        let pr = pricing();
        credit(&alice, pr.create_repo + pr.push_base + pr.push_per_byte * 1000 + 1);
        create_repo("t-rent", &alice, false).unwrap();
        let pool_before = crate::funding::pool();
        // A push charges base + per byte and attributes the bytes.
        charge_push("t-rent", 1000).unwrap();
        assert_eq!(balance(&alice), 1);
        assert_eq!(meta("t-rent").unwrap().storage_bytes, 1000);
        // The fee is git-side work: it funds the git canister.
        let fee = pr.push_base + pr.push_per_byte * 1000;
        assert_eq!(crate::funding::pool(), pool_before + fee);
        // Cannot afford another push.
        assert!(charge_push("t-rent", 1).unwrap_err().contains("insufficient"));
        assert_eq!(crate::funding::pool(), pool_before + fee, "a refused push earns nothing");
        // One year of rent on 1000 bytes.
        let start = now_ns();
        set_test_now(start + YEAR_NS as u64);
        let (charged, collected) = charge_rent_all();
        assert_eq!(charged, 1);
        // Owner had 1 cycle: pays it, goes delinquent.
        assert_eq!(collected, 1);
        assert_eq!(crate::funding::pool(), pool_before + fee + 1, "rent funds the git canister too");
        assert!(meta("t-rent").unwrap().delinquent);
        assert!(charge_push("t-rent", 1).unwrap_err().contains("rent"));
        assert!(charge_action("t-rent", 5, "evm").unwrap_err().contains("rent"));
        // What was not paid is owed: the clock moved only as far as the
        // one cycle reached, and the repo's info says what is due.
        let year = 1000 * pr.rent_per_byte_year;
        assert_eq!(repo_info("t-rent").unwrap().rent_owed, year - 1);
        // A deposit short of it is taken whole and clears nothing.
        credit(&alice, year / 2);
        let (_, part) = charge_rent_all();
        assert_eq!(part, year / 2);
        assert_eq!(balance(&alice), 0);
        assert!(meta("t-rent").unwrap().delinquent, "half the debt is not the debt");
        assert!(charge_push("t-rent", 1).unwrap_err().contains("rent"));
        let owed = repo_info("t-rent").unwrap().rent_owed;
        assert!(owed >= year - 1 - year / 2 && owed <= year - year / 2, "{owed}");
        // A tick with nothing to take leaves the debt where it is.
        assert_eq!(charge_rent_all(), (1, 0));
        assert_eq!(repo_info("t-rent").unwrap().rent_owed, owed);
        // A deposit that covers it and the next tick clear the repo,
        // charging the arrears and the year since.
        credit(&alice, 3 * year + pr.push_base + pr.push_per_byte);
        set_test_now(start + 2 * YEAR_NS as u64);
        let (_, collected2) = charge_rent_all();
        assert_eq!(collected2, owed + year);
        assert!(!meta("t-rent").unwrap().delinquent);
        assert_eq!(meta("t-rent").unwrap().rent_paid_to_ns, start + 2 * YEAR_NS as u64);
        assert_eq!(repo_info("t-rent").unwrap().rent_owed, 0);
        assert!(charge_push("t-rent", 1).is_ok());
        // The clock's arithmetic: a payment moves it by the share of the
        // time it pays for, rounded down, and never past now.
        assert_eq!(rent_paid_to(100, 200, 10, 0), 100);
        assert_eq!(rent_paid_to(100, 200, 10, 5), 150);
        assert_eq!(rent_paid_to(100, 200, 3, 1), 133);
        assert_eq!(rent_paid_to(100, 200, 10, 10), 200);
        assert_eq!(rent_paid_to(100, 200, 10, 11), 200);
        assert_eq!(rent_paid_to(0, u64::MAX, u64::MAX, u64::MAX - 1), u64::MAX - 1);
        set_test_now(start);
    }

    /// An action charge names its payer, and refunding that payer restores
    /// the balance exactly: what a registry publish that fails before its
    /// broadcast relies on.
    #[test]
    fn charged_action_names_payer_for_refund() {
        let bob = p(22);
        let pr = pricing();
        credit(&bob, pr.create_repo + 100);
        create_repo("t-refund", &bob, false).unwrap();
        let before = balance(&bob);
        assert_eq!(charge_action("t-refund", 60, "evm"), Ok(Some(bob)));
        assert_eq!(balance(&bob), before - 60);
        refund(&bob, 60);
        assert_eq!(balance(&bob), before);
        // refund_action: a partial refund to the payer; nothing for an
        // exempt repo's None payer.
        charge_action("t-refund", 60, "evm").unwrap();
        refund_action(Some(bob), 25);
        assert_eq!(balance(&bob), before - 35);
        refund_action(None, 25);
        assert_eq!(balance(&bob), before - 35);
    }

    /// Phase 3 step 7: the authority answers which repos exist, and their
    /// labels, from its own records. A repo the git side holds and the
    /// authority has no record of does not exist for it. One created before
    /// tenancy has an ownerless record, and is exempt.
    #[test]
    fn legacy_repos_are_ownerless_and_exempt() {
        store::create_repo("t-unknown").unwrap();
        assert!(!repo_exists("t-unknown"));
        assert!(charge_push("t-unknown", 1).unwrap_err().contains("no such repo"));
        // Nor is any commit of it approved: no record says it needs no votes.
        assert!(!approved("t-unknown", &"ab".repeat(20)));
        test_repo("t-legacy");
        assert!(approved("t-legacy", &"ab".repeat(20)), "a repo on record that requires no votes");
        let m = meta("t-legacy").unwrap();
        assert_eq!((m.owner, m.label.as_deref()), (None, Some("t-legacy")));

        charge_push("t-legacy", 10_000_000).unwrap();
        assert_eq!(meta("t-legacy").unwrap().storage_bytes, 0, "no one to charge the bytes to");
        assert_eq!(charge_action("t-legacy", u64::MAX, "evm"), Ok(None));
        assert!(repo_info("t-legacy").unwrap().exempt);
        // Anyone may push to a legacy repo only as an operator; tokens still
        // gate the HTTP path.
        assert!(crate::mirror::may_write("t-legacy", &p(31), false).is_err());
        assert!(crate::mirror::may_write("t-legacy", &p(31), true).is_ok());
        // Rent passes it by.
        charge_rent_all();
        assert!(!meta("t-legacy").unwrap().delinquent);
    }

    /// A repo created through the authority records its label.
    #[test]
    fn repos_record_their_labels() {
        let owner = p(32);
        credit(&owner, 10_000_000_000);
        create_repo("My_Labelled", &owner, false).unwrap();
        assert_eq!(meta("My_Labelled").unwrap().label.as_deref(), Some("my-labelled"));
    }

    /// What the git side asks to charge is checked as far as this side
    /// can (audit item 7): no charge for more bytes, or a longer read,
    /// than a push comes to, and no owner charged more for pushes than
    /// the hour's allowance, which comes back evenly over the hour. The
    /// cover the git side holds is no more than the allowance, and is
    /// written again whenever the allowance holds a charge back, and at
    /// the hourly tick until it is whole.
    /// A push that hands the authority a deploy job is charged for the
    /// job's bytes too, at the per-byte price (Cover::charge_job), and
    /// they count toward no rent, since the job is not stored; the git
    /// side's cover counts the same fee.
    #[test]
    fn a_push_pays_for_the_job_it_hands_over() {
        let owner = p(38);
        credit(&owner, 100_000_000_000_000);
        create_repo("t-job", &owner, false).unwrap();
        let pr = pricing();
        let (before, counted) = (balance(&owner), cover_of(&owner).charged);
        let c = PushCharge { bytes: 1_000, job: 2_000_000, payer: Some(owner), ..PushCharge::default() };
        charge("t-job", c).unwrap();
        let fee = pr.push_base + pr.push_per_byte * 2_001_000;
        assert_eq!(balance(&owner), before - fee);
        assert_eq!(meta("t-job").unwrap().storage_bytes, 1_000, "the job is no rent's");
        assert_eq!(cover_of(&owner).charged, counted + fee);
        let git_side = Cover::of(0, 0, pr.push_base, pr.push_per_byte).charge_job(c.bytes, c.read, c.job);
        assert_eq!(git_side, fee);
    }

    #[test]
    fn push_charges_are_bounded_and_so_is_their_rate() {
        use crate::mirrors;
        let marked = |who: &Principal| mirrors::covers_pending().contains(who);
        let start = 1_000 * HOUR_NS;
        set_test_now(start);
        let (owner, other) = (p(36), p(37));
        for who in [owner, other] {
            credit(&who, 100_000_000_000_000);
        }
        create_repo("t-drain", &owner, false).unwrap();
        create_repo("t-other", &other, false).unwrap();
        let before = balance(&owner);
        let at = |bytes, read| PushCharge { bytes, read, ..PushCharge::default() };
        // The largest push: the most bytes, and the largest deploy job.
        let largest = PushCharge { job: MAX_JOB_BYTES as u64, ..at(MAX_CHARGED_BYTES, 0) };
        for c in [
            at(MAX_CHARGED_BYTES + 1, 0),
            at(0, MAX_CHARGED_READ + 1),
            PushCharge { job: MAX_JOB_BYTES as u64 + 1, ..at(0, 0) },
            PushCharge { refused: true, ..at(MAX_CHARGED_BYTES + 1, 0) },
        ] {
            let e = charge("t-drain", c).unwrap_err();
            assert!(e.contains("more than any push comes to"), "{e}");
        }
        assert_eq!(balance(&owner), before);
        assert_eq!(meta("t-drain").unwrap().storage_bytes, 0);

        // The largest push fits in an hour once. The next is refused, and
        // a refused push pays no more than is left of the hour's.
        let pr = pricing();
        let (most, hourly) = (max_push_fee(&pr), pr.push_fees_per_hour.unwrap());
        assert_eq!(hourly, DEFAULT_PUSH_FEES_PER_HOUR);
        assert!(most < hourly && hourly < 2 * most, "{most} {hourly}");
        // The git side hears of the allowance as the cover: the balance
        // is more, so the cover is the allowance.
        assert_eq!(cover_of(&owner).cycles, Cover::rounded(hourly));
        run(mirrors::flush_all());
        charge("t-drain", largest).unwrap();
        assert_eq!(balance(&owner), before - most);
        assert!(!marked(&owner), "a charge the allowance pays: the git side counts it as this side does");
        assert_eq!(cover_of(&owner).cycles, Cover::rounded(hourly - most));
        let e = charge("t-drain", largest).unwrap_err();
        assert!(e.contains("fits again within 47 minutes"), "{e}");
        assert_eq!(balance(&owner), before - most);
        assert!(marked(&owner), "a cover the allowance does not pay for: written again");
        run(mirrors::flush_all());
        // The git side charges the push as refused: what is left pays.
        charge("t-drain", PushCharge { refused: true, ..at(MAX_CHARGED_BYTES, 0) }).unwrap();
        assert_eq!(balance(&owner), before - hourly, "the rest of the hour's allowance");
        assert!(marked(&owner), "held back: the git side counted the whole fee");
        assert_eq!(cover_of(&owner).cycles, 0);
        assert!(charge("t-drain", at(0, 0)).is_err(), "not even the base fee");
        // Another owner's allowance is theirs.
        charge("t-other", largest).unwrap();

        // It comes back evenly: half an hour on, half of it.
        set_test_now(start + HOUR_NS / 2);
        assert_eq!(push_allowance(&owner, hourly, now_ns()), hourly / 2);
        assert!(charge("t-drain", largest).is_err());
        charge("t-drain", at(1_000, 0)).unwrap();
        // An hour after an owner's last charge it is whole. The hourly
        // tick writes the cover of each owner whose allowance was spent,
        // and forgets those whole again.
        set_test_now(start + 2 * HOUR_NS);
        assert_eq!(push_allowance(&owner, hourly, now_ns()), hourly);
        charge("t-other", at(1_000, 0)).unwrap();
        run(mirrors::flush_all());
        refresh_allowance_covers(now_ns());
        assert!(marked(&owner) && marked(&other));
        assert_eq!(crate::kv::keys_with_prefix(ALLOWANCE), vec![allowance_key(&other)]);
        assert_eq!(cover_of(&owner).cycles, Cover::rounded(hourly));
        charge("t-drain", largest).unwrap();

        // A table whose allowance is under the largest push is refused,
        // and so is one whose prices make the largest push more than the
        // default allowance, unless it raises the allowance too.
        assert!(check_pricing(&Pricing { push_fees_per_hour: Some(most), ..pr.clone() }).is_ok());
        let e = check_pricing(&Pricing { push_fees_per_hour: Some(most - 1), ..pr.clone() }).unwrap_err();
        assert!(e.contains("push_fees_per_hour"), "{e}");
        let dear = Pricing { push_per_byte: 10_000, push_fees_per_hour: None, ..pr.clone() };
        assert!(check_pricing(&dear).is_err());
        assert!(check_pricing(&Pricing { push_fees_per_hour: Some(max_push_fee(&dear)), ..dear.clone() }).is_ok());
        // One stored before the check had it is held to it all the same.
        assert_eq!(push_fees_per_hour(&dear), max_push_fee(&dear));
        assert_eq!(push_fees_per_hour(&pr), hourly);
    }

    /// A controller off the allowlist is an operator for billing too, and
    /// the exemption follows it: once removed, its repo pays, with rent from
    /// then on rather than back to creation.
    #[test]
    fn controller_owned_repos_are_exempt_while_controller() {
        let c = p(61);
        set_test_controller(c, true);
        assert!(is_operator(&c));
        create_repo("t-ctl", &c, true).unwrap();
        assert!(repo_info("t-ctl").unwrap().exempt);
        assert_eq!(charge_action("t-ctl", 5, "evm"), Ok(None));
        // A push is free but its bytes still count, for rent if the
        // exemption ends.
        charge_push("t-ctl", 1000).unwrap();
        assert_eq!(balance(&c), 0);
        assert_eq!(meta("t-ctl").unwrap().storage_bytes, 1000);
        // A year exempt: no rent, and the clock moves with it.
        let start = now_ns();
        set_test_now(start + YEAR_NS as u64);
        charge_rent_all();
        assert!(!meta("t-ctl").unwrap().delinquent);
        assert_eq!(meta("t-ctl").unwrap().rent_paid_to_ns, start + YEAR_NS as u64);
        // Removed as controller: the repo is billed like any tenant's.
        set_test_controller(c, false);
        assert!(!is_operator(&c));
        assert!(!repo_info("t-ctl").unwrap().exempt);
        assert!(charge_action("t-ctl", 5, "evm").unwrap_err().contains("insufficient"));
        let pr = pricing();
        credit(&c, 1_000_000_000);
        set_test_now(start + 2 * YEAR_NS as u64);
        let (_, collected) = charge_rent_all();
        assert_eq!(collected, 1000 * pr.rent_per_byte_year);
        set_test_now(start);
    }

    #[test]
    fn only_the_owner_requires_signed_pushes() {
        let (alice, w) = (p(51), p(52));
        credit(&alice, 10_000_000_000);
        create_repo("t-signed", &alice, false).unwrap();
        add_member("t-signed", &alice, false, w, Role::Writer).unwrap();
        assert!(!crate::mirror::requires_signed_push("t-signed"));
        assert!(set_require_signed_push("t-signed", &w, false, true).is_err());
        set_require_signed_push("t-signed", &alice, false, true).unwrap();
        assert!(crate::mirror::requires_signed_push("t-signed"));
        assert!(repo_info("t-signed").unwrap().require_signed_push);
        set_require_signed_push("t-signed", &alice, false, false).unwrap();
        assert!(!crate::mirror::requires_signed_push("t-signed"));
    }

    /// A vote-gated repo deploys its approved commits in the order they
    /// were approved, whatever commit the git side names: not one approved
    /// before a commit that has deployed since and is still approved.
    #[test]
    fn a_gated_repo_deploys_in_the_order_of_its_approvals() {
        let (alice, v) = (p(51), p(52));
        credit(&alice, 10_000_000_000);
        create_repo("t-order", &alice, false).unwrap();
        let c1 = store::commit_file_for_tests("t-order", "f", b"one", None);
        let c2 = store::commit_file_for_tests("t-order", "f", b"two", Some(c1));
        let c3 = store::commit_file_for_tests("t-order", "f", b"three", Some(c2));
        let [c1, c2, c3] = [c1, c2, c3].map(|c| store::oid_hex(&c));
        add_member("t-order", &alice, false, v, Role::Voter).unwrap();
        set_required_votes("t-order", &alice, false, 1).unwrap();
        let at = |s: u64| set_test_now(1_800_000_000_000_000_000 + s * 1_000_000_000);
        let in_order = |c: &str| deploy_in_order("t-order", c);
        let set = || crate::kv::get_json::<BTreeMap<String, Entered>>(&entered_key("t-order")).unwrap_or_default();

        // c1, then c3, approved, and c1 deployed: both may deploy.
        at(1);
        vote("t-order", &alice, &c1, true).unwrap();
        at(2);
        vote("t-order", &alice, &c3, true).unwrap();
        deploy_started("t-order", &c1);
        assert!(in_order(&c1).is_ok() && in_order(&c3).is_ok());
        // c3 deployed: c1, approved before it, no longer may.
        deploy_started("t-order", &c3);
        let e = in_order(&c1).unwrap_err();
        assert!(e.contains(&format!("{c1} was approved before {c3}, which has deployed since")), "{e}");
        assert!(in_order(&c3).is_ok(), "the commit deployed may deploy again");
        // The order is the approvals', not the line: c2, below c3 but
        // approved after it, may.
        at(3);
        vote("t-order", &v, &c2, true).unwrap();
        assert!(in_order(&c2).is_ok());

        // Withdrawing c3 takes it out of the set, and c1 may deploy again,
        // as the git side falls back to it.
        at(4);
        vote("t-order", &alice, &c3, false).unwrap();
        assert!(in_order(&c1).is_ok());
        deploy_started("t-order", &c1);
        // Approved again, c3 enters anew and has not deployed since: c1
        // may still deploy, until c3 does.
        at(5);
        vote("t-order", &alice, &c3, true).unwrap();
        assert!(in_order(&c1).is_ok());
        deploy_started("t-order", &c3);
        assert!(in_order(&c1).is_err());
        // A threshold none of them reach takes them all out; lowered
        // again, they enter at that moment, with no order among them.
        at(6);
        set_required_votes("t-order", &alice, false, 2).unwrap();
        assert!(set().is_empty());
        at(7);
        set_required_votes("t-order", &alice, false, 1).unwrap();
        let s = set();
        assert_eq!(s.len(), 3);
        assert!(s.values().all(|e| e.at_ns == 1_800_000_007_000_000_000 && e.deployed.is_none()));
        deploy_started("t-order", &c3);
        assert!(in_order(&c1).is_ok());
        // What the git side is sent is the record, and the record is what
        // a count of every counted commit's ballots comes to.
        let sent = || approved_of("t-order").unwrap().unwrap().into_iter().collect::<std::collections::BTreeSet<_>>();
        let recount = || approved_keys("t-order", &meta("t-order").unwrap()).unwrap().into_iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(sent(), recount());
        assert_eq!(sent().len(), 3);
        // A ballot that takes one commit under the threshold takes that
        // one out, and one that puts it back puts it in.
        vote("t-order", &alice, &c2, false).unwrap();
        assert_eq!(sent(), recount());
        vote("t-order", &v, &c2, false).unwrap();
        assert_eq!(sent(), recount());
        assert!(sent().len() == 2 && !sent().contains(&subject(&parse_oid(&c2).unwrap()).key()));
        vote("t-order", &alice, &c2, true).unwrap();
        assert_eq!(sent(), recount());
        assert_eq!(sent().len(), 3);

        // Ballots of principals who vote no longer are kept, to a number:
        // past it the oldest of them go, and none of a voter's.
        let stored = |n: usize| -> Vec<Approval> {
            (0..n).map(|i| Approval::new(Approver::from(Principal::from_slice(&[9, 9, (i >> 8) as u8, i as u8])), ic_multisig::Decision::Approve, i as u64)).chain([Approval::new(Approver::from(alice), ic_multisig::Decision::Approve, 0)]).collect()
        };
        assert_eq!(kept_ballots("t-order", stored(MAX_BALLOTS - 1)).len(), MAX_BALLOTS);
        let kept = kept_ballots("t-order", stored(MAX_BALLOTS + 9));
        assert_eq!(kept.len(), MAX_BALLOTS);
        assert!(kept.iter().any(|b| b.approver == Approver::from(alice)), "the owner's, though it is the oldest");
        assert_eq!(kept.iter().filter(|b| b.approver != Approver::from(alice)).map(|b| b.at_ns).min(), Some(10), "the ten oldest of the others went");

        // A commit the ballots approve but this side no longer counts (one
        // past the end of the list) is not in the set the git side is sent.
        let k1 = subject(&parse_oid(&c1).unwrap()).key();
        let list: Vec<Counted> = counted("t-order").into_iter().filter(|c| c.key != k1).collect();
        crate::kv::set_json(&counted_key("t-order"), &list);
        at(8);
        // The list is cut when a ballot finds it full (`count_in`), and
        // the set is counted whole then (`note_ballot`); a ballot that
        // cuts nothing moves its own commit alone.
        note_approved_set("t-order", &meta("t-order").unwrap());
        vote("t-order", &v, &c2, true).unwrap();
        assert!(approved("t-order", &c1));
        let e = in_order(&c1).unwrap_err();
        assert!(e.contains("not among the approved commits this side counts"), "{e}");
        // A ballot on it counts it again: it enters now.
        vote("t-order", &alice, &c1, true).unwrap();
        assert!(in_order(&c1).is_ok());

        // A repo from before the record starts from its ballots, replayed:
        // c2 (approved at 8) and c1 (at 8, its approval cast again) after
        // c3 (at 5).
        forget_entered("t-order");
        deploy_started("t-order", &c2);
        assert!(in_order(&c1).is_ok() && in_order(&c2).is_ok());
        assert!(in_order(&c3).unwrap_err().contains(&format!("{c3} was approved before {c2}")));
        let s = set();
        assert_eq!(s.len(), 3);
        assert_eq!(s.values().filter(|e| e.deployed.is_some()).count(), 1);

        // A repo that requires no votes deploys in whatever order.
        set_required_votes("t-order", &alice, false, 0).unwrap();
        assert!(in_order(&c3).is_ok());
        assert!(crate::kv::get_json::<BTreeMap<String, Entered>>(&entered_key("t-order")).is_none());
    }

    #[test]
    fn votes_gate_deploys() {
        let (alice, v1, v2, w) = (p(41), p(42), p(43), p(44));
        credit(&alice, 10_000_000_000);
        create_repo("t-vote", &alice, false).unwrap();
        let commit = store::oid_hex(&store::commit_file_for_tests("t-vote", "f", b"x", None));
        // No threshold: approved by default.
        assert!(approved("t-vote", &commit));
        // A threshold nobody could reach is refused; add voters first.
        assert!(set_required_votes("t-vote", &alice, false, 2).is_err());
        add_member("t-vote", &alice, false, v1, Role::Voter).unwrap();
        add_member("t-vote", &alice, false, v2, Role::Voter).unwrap();
        add_member("t-vote", &alice, false, w, Role::Writer).unwrap();
        set_required_votes("t-vote", &alice, false, 2).unwrap();
        assert!(!approved("t-vote", &commit));
        // Writers cannot vote; unknown commits are refused.
        assert!(vote("t-vote", &w, &commit, true).is_err());
        assert!(vote("t-vote", &v1, &"0".repeat(40), true).is_err());
        assert_eq!(counts(vote("t-vote", &v1, &commit, true)), (1, 2));
        assert!(!approved("t-vote", &commit));
        // The owner counts as a voter.
        let t = vote("t-vote", &alice, &commit, true).unwrap();
        assert_eq!((t.approvals, t.required, t.reached), (2, 2, true));
        assert!(approved("t-vote", &commit));
        // A ballot can be changed; a removed voter's ballot stops counting.
        assert_eq!(counts(vote("t-vote", &alice, &commit, false)), (1, 2));
        assert_eq!(counts(vote("t-vote", &v2, &commit, true)), (2, 2));
        remove_member("t-vote", &alice, false, v2).unwrap();
        assert!(!approved("t-vote", &commit));
        assert_eq!(votes("t-vote", &commit).len(), 3);
        // Shrinking the approvers below the threshold is refused too, by
        // removal or by a transfer that drops the new owner's voter row.
        assert!(remove_member("t-vote", &alice, false, v1).is_err());
        // ...or by making the voter a writer, which saves nothing.
        let e = add_member("t-vote", &alice, false, v1, Role::Writer).unwrap_err();
        assert!(e.contains("lower required_votes or add voters first"), "{e}");
        assert!(has_role(&meta("t-vote").unwrap(), &v1, Role::Voter));
        assert!(transfer_repo("t-vote", &alice, false, v1).is_err());
        assert_eq!(meta("t-vote").unwrap().owner, Some(alice));
        assert_eq!(repos_of(&v1), vec!["t-vote".to_string()]);
    }

    /// An objection counts -1 and must say why; one more approval outweighs
    /// it. The wiring here is thin (the rule is the crate's), so this checks
    /// what ic-git adds: the reason's handling, the API view, and that
    /// `approved` -- what the site and the deploy queue ask -- follows the
    /// net count.
    #[test]
    fn objections_count_against_and_carry_a_reason() {
        let (alice, v1, v2) = (p(61), p(62), p(63));
        credit(&alice, 10_000_000_000);
        create_repo("t-obj", &alice, false).unwrap();
        let commit = store::oid_hex(&store::commit_file_for_tests("t-obj", "f", b"y", None));
        add_member("t-obj", &alice, false, v1, Role::Voter).unwrap();
        add_member("t-obj", &alice, false, v2, Role::Voter).unwrap();
        // With no votes required an objection is recorded and gates
        // nothing: the ballot's reply, the API's count and `approved` agree.
        let t = cast_ballot("t-obj", &v1, &commit, Vote::Object, Some("early".into())).unwrap();
        assert_eq!((t.objections, t.required, t.reached), (1, 0, true));
        assert!(tally("t-obj", &commit).is_some_and(|t| t.reached) && approved("t-obj", &commit));
        vote("t-obj", &v1, &commit, false).unwrap();
        set_required_votes("t-obj", &alice, false, 1).unwrap();
        assert!(tally("t-obj", &commit).is_some_and(|t| !t.reached));

        let t = cast_ballot("t-obj", &alice, &commit, Vote::Approve, None).unwrap();
        assert_eq!((t.approvals, t.objections, t.required, t.reached), (1, 0, 1, true));
        assert!(approved("t-obj", &commit));

        // No reason, or a blank one: refused, and the approval still stands.
        let e = cast_ballot("t-obj", &v1, &commit, Vote::Object, None).unwrap_err();
        assert!(e.contains("reason"), "{e}");
        assert!(cast_ballot("t-obj", &v1, &commit, Vote::Object, Some("  ".into())).is_err());
        assert!(cast_ballot("t-obj", &v1, &commit, Vote::Object, Some("x".repeat(1025))).is_err());
        assert!(approved("t-obj", &commit));

        // With a reason: the commit drops below the threshold.
        let t = cast_ballot("t-obj", &v1, &commit, Vote::Object, Some(" skips the migration ".into())).unwrap();
        assert_eq!((t.approvals, t.objections, t.reached), (1, 1, false));
        assert!(!approved("t-obj", &commit));
        let b = votes("t-obj", &commit);
        let obj = b.iter().find(|b| b.principal == v1).unwrap();
        assert_eq!((obj.decision, obj.approve), (Vote::Object, false));
        assert_eq!(obj.reason.as_deref(), Some("skips the migration"));
        let yes = b.iter().find(|b| b.principal == alice).unwrap();
        assert_eq!((yes.decision, yes.approve, yes.reason.as_deref()), (Vote::Approve, true, None));

        // Not a veto: one more approval outweighs it.
        let t = cast_ballot("t-obj", &v2, &commit, Vote::Approve, None).unwrap();
        assert_eq!((t.approvals, t.objections, t.reached), (2, 1, true));
        assert!(approved("t-obj", &commit));

        // A rejection weighs nothing either way; the old two-way call maps
        // onto it. The objector changing to reject lifts the objection.
        assert_eq!(counts(vote("t-obj", &v2, &commit, false)), (1, 1));
        assert!(!approved("t-obj", &commit));
        let t = vote("t-obj", &v1, &commit, false).unwrap();
        assert_eq!((t.approvals, t.objections, t.reached), (1, 0, true));
        assert!(approved("t-obj", &commit));
        // An approval may carry a reason too; a rejection may as well.
        let t = cast_ballot("t-obj", &v2, &commit, Vote::Approve, Some("reviewed".into())).unwrap();
        assert_eq!(t.approvals, 2);
        assert_eq!(
            votes("t-obj", &commit).iter().find(|b| b.principal == v2).unwrap().reason.as_deref(),
            Some("reviewed")
        );
    }

    /// The git side's mirrors (mirror.rs) follow every change the authority
    /// makes -- members, threshold, ballots, the signed-push flag -- and an
    /// upgrade from a release without them fills them in.
    #[test]
    fn the_mirrors_follow_the_authority() {
        use crate::mirror;
        let (alice, v1, w) = (p(91), p(92), p(93));
        credit(&alice, 10_000_000_000);
        create_repo("t-mirror", &alice, false).unwrap();
        let c = store::commit_file_for_tests("t-mirror", "f", b"mirrored", None);
        let hex = store::oid_hex(&c);
        assert_eq!(mirror::commit_key(c.as_slice()), subject(&c).key(), "both sides name a commit alike");

        assert!(mirror::approved("t-mirror").is_none(), "no votes required: the tip is served");
        add_member("t-mirror", &alice, false, v1, Role::Voter).unwrap();
        add_member("t-mirror", &alice, false, w, Role::Writer).unwrap();
        assert!(mirror::may_write("t-mirror", &alice, false).is_ok());
        assert!(mirror::may_write("t-mirror", &w, false).is_ok());
        assert!(mirror::may_write("t-mirror", &v1, false).is_err(), "voters do not push");

        set_required_votes("t-mirror", &alice, false, 1).unwrap();
        assert!(!mirror::approved("t-mirror").unwrap().contains(&c));
        vote("t-mirror", &alice, &hex, true).unwrap();
        assert!(mirror::approved("t-mirror").unwrap().contains(&c));
        set_required_votes("t-mirror", &alice, false, 2).unwrap();
        assert!(!mirror::approved("t-mirror").unwrap().contains(&c), "a raised threshold");
        vote("t-mirror", &v1, &hex, true).unwrap();
        assert!(mirror::approved("t-mirror").unwrap().contains(&c));
        cast_ballot("t-mirror", &v1, &hex, Vote::Object, Some("no".into())).unwrap();
        assert!(!mirror::approved("t-mirror").unwrap().contains(&c), "an objection");

        assert!(!mirror::requires_signed_push("t-mirror"));
        set_require_signed_push("t-mirror", &alice, false, true).unwrap();
        assert!(mirror::requires_signed_push("t-mirror"));
    }

    /// A governed repo deploys committed .wasm only: governing waits for a
    /// .wasm config, and afterwards neither a policy change nor the config
    /// setter (which a ballot applies through) accepts a compiled source.
    #[test]
    fn governed_repo_deploys_wasm_only() {
        let (alice, app) = (p(81), p(82));
        credit(&alice, 10_000_000_000);
        create_repo("t-wasm", &alice, false).unwrap();
        set_app_canister("t-wasm", app).unwrap();
        set_required_votes("t-wasm", &alice, false, 1).unwrap();
        let target = app.to_text();

        run(crate::configs::set_wasm("t-wasm", target.clone(), "app.wat".into())).unwrap();
        let e = mark_governed("t-wasm", &alice).unwrap_err();
        assert!(e.contains(".wasm only") && e.contains("app.wat"), "{e}");
        assert!(!meta("t-wasm").unwrap().governed);
        run(crate::configs::set_wasm("t-wasm", target.clone(), "app.wasm".into())).unwrap();
        assert_eq!(mark_governed("t-wasm", &alice).unwrap(), app);

        for path in ["app.wat", "src/app.lang"] {
            let change = PolicyChange::WasmDeploy { target: target.clone(), source_path: path.into() };
            let e = propose_policy_change("t-wasm", &alice, change, Vote::Approve, None).unwrap_err();
            assert!(e.contains(".wasm only"), "{e}");
            assert!(run(crate::configs::set_wasm("t-wasm", target.clone(), path.into())).is_err());
        }
        assert!(proposals("t-wasm").is_empty());
        let change = PolicyChange::WasmDeploy { target: target.clone(), source_path: "v2.wasm".into() };
        let (t, apply) = propose_policy_change("t-wasm", &alice, change, Vote::Approve, None).unwrap();
        assert!(t.reached && apply.is_some());
    }

    /// The votes cannot move the owner's seat without the owner: under one
    /// required vote a voter's own ballot reaches any change, and a Transfer
    /// to a new owner waits for the owner's approval all the same.
    #[test]
    fn voted_transfer_waits_for_the_owner() {
        let (alice, v1, v2, out, app) = (p(171), p(172), p(173), p(174), p(175));
        credit(&alice, 10_000_000_000);
        create_repo("t-seat", &alice, false).unwrap();
        add_member("t-seat", &alice, false, v1, Role::Voter).unwrap();
        add_member("t-seat", &alice, false, v2, Role::Voter).unwrap();
        set_required_votes("t-seat", &alice, false, 1).unwrap();
        let to = |new_owner| PolicyChange::Transfer { new_owner };
        let seat = || {
            let m = meta("t-seat").unwrap();
            (m.owner, m.pending_owner)
        };

        // Not governed yet, and the rule already holds: the ballot path is
        // open to a voter wherever votes are required.
        let (t, _) = propose_policy_change("t-seat", &v1, to(v1), Vote::Approve, None).unwrap();
        assert_eq!((t.approvals, t.required, t.reached), (1, 1, false));
        assert_eq!(seat(), (Some(alice), None));
        assert!(run(accept_transfer("t-seat", &v1)).is_err());

        set_app_canister("t-seat", app).unwrap();
        mark_governed("t-seat", &alice).unwrap();

        // Naming a principal that is no voter is no way around it, and
        // neither is every other voter's approval.
        let (t, _) = propose_policy_change("t-seat", &v1, to(out), Vote::Approve, None).unwrap();
        assert!(!t.reached);
        let (t, _) = propose_policy_change("t-seat", &v2, to(v1), Vote::Approve, None).unwrap();
        assert_eq!((t.approvals, t.reached), (2, false));
        assert_eq!(seat(), (Some(alice), None));
        // Both wait, listed as not reached.
        let pending = proposals("t-seat");
        assert_eq!(pending.len(), 2);
        assert!(pending.iter().all(|p| !p.reached && p.approvals >= p.required));

        // What one vote does decide, it still decides alone.
        let (t, _) = propose_policy_change("t-seat", &v1, PolicyChange::AddVoter { principal: out }, Vote::Approve, None).unwrap();
        assert!(t.reached);
        let (t, _) = propose_policy_change("t-seat", &out, to(v1), Vote::Approve, None).unwrap();
        assert_eq!((t.approvals, t.reached), (3, false));

        // The owner's ballot has to be an approval.
        let (t, _) = propose_policy_change("t-seat", &alice, to(v1), Vote::Reject, None).unwrap();
        assert!(!t.reached);
        assert_eq!(seat(), (Some(alice), None));
        // With it the offer is made, and v1 takes it as before.
        let (t, _) = propose_policy_change("t-seat", &alice, to(v1), Vote::Approve, None).unwrap();
        assert!(t.reached);
        assert_eq!(seat(), (Some(alice), Some(v1)));
        assert_eq!(proposals("t-seat").len(), 1, "the offer to the outsider still waits");

        // Withdrawing an offer moves nothing, and goes by its votes.
        let (t, _) = propose_policy_change("t-seat", &v2, to(alice), Vote::Approve, None).unwrap();
        assert!(t.reached);
        assert_eq!(seat(), (Some(alice), None));

        // The owner alone offers, under one required vote, and the seat
        // the new owner holds is held the same way.
        let (t, _) = propose_policy_change("t-seat", &alice, to(v1), Vote::Approve, None).unwrap();
        assert!(t.reached);
        run(accept_transfer("t-seat", &v1)).unwrap();
        assert_eq!(seat(), (Some(v1), None));
        // v1 approved the offer to the outsider as a voter, and it was
        // still pending. It does not stand as the new owner's approval:
        // pending transfers go with the owner they were cast under, and
        // the outsider's ballot proposes it again from nothing.
        assert!(proposals("t-seat").is_empty());
        let (t, _) = propose_policy_change("t-seat", &out, to(out), Vote::Approve, None).unwrap();
        assert_eq!((t.approvals, t.reached), (1, false));
        assert_eq!(seat(), (Some(v1), None));
        let (t, _) = propose_policy_change("t-seat", &v2, to(v2), Vote::Approve, None).unwrap();
        assert!(!t.reached);
        assert_eq!(seat(), (Some(v1), None));
    }

    /// A change that came to have its votes without a ballot -- the
    /// threshold was lowered under it -- is not applied by the next voter
    /// to say no. It waits for an approval.
    #[test]
    fn only_an_approval_applies_a_pending_change() {
        let (alice, v1, v2, x) = (p(171), p(172), p(173), p(174));
        credit(&alice, 10_000_000_000);
        create_repo("t-says-no", &alice, false).unwrap();
        add_member("t-says-no", &alice, false, v1, Role::Voter).unwrap();
        add_member("t-says-no", &alice, false, v2, Role::Voter).unwrap();
        set_required_votes("t-says-no", &alice, false, 2).unwrap();
        let add = PolicyChange::AddVoter { principal: x };
        let (t, _) = propose_policy_change("t-says-no", &v1, add.clone(), Vote::Approve, None).unwrap();
        assert_eq!((t.approvals, t.required, t.reached), (1, 2, false));
        // The owner lowers the threshold: the change has its one vote now.
        set_required_votes("t-says-no", &alice, false, 1).unwrap();
        assert!(proposals("t-says-no")[0].reached);
        // A rejection and an objection are recorded, and apply nothing.
        let (t, _) = propose_policy_change("t-says-no", &v2, add.clone(), Vote::Reject, None).unwrap();
        assert_eq!((t.approvals, t.reached), (1, false));
        assert!(!has_role(&meta("t-says-no").unwrap(), &x, Role::Voter));
        assert_eq!(proposals("t-says-no").into_iter().map(|p| p.change).collect::<Vec<_>>(), vec![add.clone()]);
        // An approval does: the first approver's own, said again.
        let (t, _) = propose_policy_change("t-says-no", &v1, add.clone(), Vote::Approve, None).unwrap();
        assert!(t.reached);
        assert!(has_role(&meta("t-says-no").unwrap(), &x, Role::Voter));
        assert!(proposals("t-says-no").is_empty());
    }

    /// Governing locks the policy: the owner's mutators refuse what is now
    /// the voters' decision, required votes cannot reach 0, and the one path
    /// left -- a ballot on the change -- applies it exactly when the same
    /// rule a commit passes under is met. Writers stay the owner's.
    #[test]
    fn governed_repo_decides_its_policy_by_vote() {
        let (alice, v1, v2, w, app) = (p(71), p(72), p(73), p(74), p(75));
        credit(&alice, 10_000_000_000);
        create_repo("t-gov", &alice, false).unwrap();
        add_member("t-gov", &alice, false, v1, Role::Voter).unwrap();
        add_member("t-gov", &alice, false, w, Role::Writer).unwrap();

        // Ungoverned with no votes required there is nothing to vote on: a
        // ballot would be reached at once, whatever it said.
        let e = propose_policy_change("t-gov", &v1, PolicyChange::Transfer { new_owner: v1 }, Vote::Reject, None).unwrap_err();
        assert!(e.contains("requires no votes"), "{e}");
        assert_eq!(meta("t-gov").unwrap().owner, Some(alice));

        // Preconditions: an app canister and votes required; owner only.
        assert!(mark_governed("t-gov", &alice).unwrap_err().contains("no app canister"));
        set_app_canister("t-gov", app).unwrap();
        assert!(mark_governed("t-gov", &alice).unwrap_err().contains("required votes"));
        assert!(!meta("t-gov").unwrap().governed);
        set_required_votes("t-gov", &alice, false, 1).unwrap();
        assert!(mark_governed("t-gov", &v1).unwrap_err().contains("only the owner"));
        // The flag goes on before the controller call and locks the policy
        // while it is in flight; a failed call takes it off again.
        assert_eq!(mark_governed("t-gov", &alice).unwrap(), app);
        assert!(repo_info("t-gov").unwrap().governed);
        assert!(set_required_votes("t-gov", &alice, false, 0).unwrap_err().contains("propose_policy_change"));
        assert!(mark_governed("t-gov", &alice).unwrap_err().contains("already governed"));
        unmark_governed("t-gov");
        assert!(!repo_info("t-gov").unwrap().governed);
        set_required_votes("t-gov", &alice, false, 1).unwrap();
        assert_eq!(mark_governed("t-gov", &alice).unwrap(), app);
        assert!(repo_info("t-gov").unwrap().governed);
        assert!(governed_target("t-gov", &app.to_text()));
        assert!(!governed_target("t-gov", &p(99).to_text()));

        // Locked: the owner's direct changes to the policy are refused...
        fn locked<T: std::fmt::Debug>(r: Result<T, String>) -> bool {
            r.unwrap_err().contains("propose_policy_change")
        }
        assert!(locked(set_required_votes("t-gov", &alice, false, 2)));
        assert!(locked(set_required_votes("t-gov", &alice, false, 0)));
        assert!(locked(add_member("t-gov", &alice, false, v2, Role::Voter)));
        assert!(locked(add_member("t-gov", &alice, false, v1, Role::Writer))); // demotes a voter
        assert!(locked(remove_member("t-gov", &alice, false, v1)));
        assert!(locked(transfer_repo("t-gov", &alice, false, v1)));
        // ...and writers are still the owner's to manage.
        remove_member("t-gov", &alice, false, w).unwrap();
        add_member("t-gov", &alice, false, w, Role::Writer).unwrap();

        // A change nobody could apply is refused before any ballot.
        let e = propose_policy_change("t-gov", &alice, PolicyChange::RequiredVotes { k: 0 }, Vote::Approve, None).unwrap_err();
        assert!(e.contains("at least one required vote"), "{e}");
        assert!(propose_policy_change("t-gov", &alice, PolicyChange::RequiredVotes { k: 5 }, Vote::Approve, None).is_err());
        assert!(propose_policy_change("t-gov", &alice, PolicyChange::RemoveVoter { principal: w }, Vote::Approve, None).is_err());
        assert!(propose_policy_change("t-gov", &alice, PolicyChange::DeployMode { mode: "wipe".into() }, Vote::Approve, None).is_err());
        // Only approvers propose.
        assert!(propose_policy_change("t-gov", &w, PolicyChange::RequiredVotes { k: 2 }, Vote::Approve, None).is_err());

        // K = 1 of 2: the owner's approval alone applies a change.
        let (t, apply) = propose_policy_change("t-gov", &alice, PolicyChange::AddVoter { principal: v2 }, Vote::Approve, None).unwrap();
        assert!(t.reached && apply.is_none());
        assert!(meta("t-gov").unwrap().members.iter().any(|m| m.principal == v2 && m.role == Role::Voter));
        assert!(proposals("t-gov").is_empty(), "an applied change is no longer pending");
        let (t, _) = propose_policy_change("t-gov", &alice, PolicyChange::RequiredVotes { k: 2 }, Vote::Approve, None).unwrap();
        assert!(t.reached);
        assert_eq!(meta("t-gov").unwrap().required_votes, 2);

        // K = 2 of 3 now: a proposal waits, is listed with its ballots, an
        // objection holds it, and a second approval over the objection does
        // not reach (1 + 1 - 1 < 2) until a third.
        let change = PolicyChange::RequiredVotes { k: 1 };
        let (t, _) = propose_policy_change("t-gov", &v1, change.clone(), Vote::Approve, None).unwrap();
        assert_eq!((t.approvals, t.required, t.reached), (1, 2, false));
        let pending = proposals("t-gov");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].change, change);
        assert_eq!((pending[0].approvals, pending[0].ballots.len()), (1, 1));
        assert_eq!(meta("t-gov").unwrap().required_votes, 2, "not applied yet");
        let (t, _) = propose_policy_change("t-gov", &v2, change.clone(), Vote::Object, Some("too low for three voters".into())).unwrap();
        assert_eq!((t.approvals, t.objections, t.reached), (1, 1, false));
        let (t, _) = propose_policy_change("t-gov", &alice, change.clone(), Vote::Approve, None).unwrap();
        assert_eq!((t.approvals, t.objections, t.reached), (2, 1, false));
        assert_eq!(proposals("t-gov")[0].ballots.len(), 3);
        // The objector relents: reached, applied, ballots cleared.
        let (t, _) = propose_policy_change("t-gov", &v2, change.clone(), Vote::Approve, None).unwrap();
        assert!(t.reached);
        assert_eq!(meta("t-gov").unwrap().required_votes, 1);
        assert!(proposals("t-gov").is_empty());
        // Proposing the same change again starts from nothing.
        let (t, _) = propose_policy_change("t-gov", &v1, PolicyChange::RequiredVotes { k: 2 }, Vote::Approve, None).unwrap();
        assert!(t.reached, "K is 1 again, so one approval applies");
        let (t, _) = propose_policy_change("t-gov", &v1, PolicyChange::RequiredVotes { k: 1 }, Vote::Approve, None).unwrap();
        assert_eq!((t.approvals, t.reached), (1, false), "the old ballots on this change were cleared");

        // Deploy config changes are decided here but applied by the caller;
        // an install mode with no config to set it on is refused up front,
        // not after the ballots are cleared.
        let e = propose_policy_change("t-gov", &v1, PolicyChange::DeployMode { mode: "reinstall".into() }, Vote::Approve, None).unwrap_err();
        assert!(e.contains("no deploy config"), "{e}");
        run(crate::configs::set_wasm("t-gov", app.to_text(), "app.wasm".into())).unwrap();
        let (t, apply) = propose_policy_change("t-gov", &v1, PolicyChange::DeployMode { mode: "reinstall".into() }, Vote::Approve, None).unwrap();
        assert!(!t.reached && apply.is_none());
        let (t, apply) = propose_policy_change("t-gov", &alice, PolicyChange::DeployMode { mode: "reinstall".into() }, Vote::Approve, None).unwrap();
        assert!(t.reached);
        assert_eq!(apply, Some(PolicyChange::DeployMode { mode: "reinstall".into() }));

        // Removing a voter and transferring go the same way; a removed
        // voter's ballots stop counting on every pending proposal.
        let (t, _) = propose_policy_change("t-gov", &alice, PolicyChange::Transfer { new_owner: v1 }, Vote::Approve, None).unwrap();
        assert!(!t.reached);
        let (t, _) = propose_policy_change("t-gov", &v1, PolicyChange::Transfer { new_owner: v1 }, Vote::Approve, None).unwrap();
        assert!(t.reached);
        // The vote offers; v1 takes it. The owner cannot take the voters'
        // offer back, and the one it was made to can.
        assert_eq!(meta("t-gov").unwrap().owner, Some(alice));
        assert!(locked(run(cancel_transfer("t-gov", &alice, false))));
        run(accept_transfer("t-gov", &v1)).unwrap();
        assert_eq!(meta("t-gov").unwrap().owner, Some(v1));
        assert!(!meta("t-gov").unwrap().members.iter().any(|m| m.principal == v1));
        // alice is now a non-member: she cannot propose, and governance holds.
        assert!(propose_policy_change("t-gov", &alice, PolicyChange::RequiredVotes { k: 1 }, Vote::Approve, None).is_err());
        assert!(meta("t-gov").unwrap().governed);

        // A pending change the policy moved under is dropped at the next
        // ballot, not listed for good. Owner v1, voter v2, K = 2; alice is
        // voted back in so that removing v2 would leave a reachable policy
        // and the proposal waits. v2 then becomes the owner by vote, which
        // takes v2 out of the members: removing v2 as a voter can no longer
        // apply.
        for who in [&v1, &v2] {
            propose_policy_change("t-gov", who, PolicyChange::AddVoter { principal: alice }, Vote::Approve, None).unwrap();
        }
        let (t, _) = propose_policy_change("t-gov", &v2, PolicyChange::RemoveVoter { principal: v2 }, Vote::Approve, None).unwrap();
        assert!(!t.reached);
        assert_eq!(proposals("t-gov").len(), 2, "k:1 and remove v2 pending");
        for who in [&v1, &v2] {
            propose_policy_change("t-gov", who, PolicyChange::Transfer { new_owner: v2 }, Vote::Approve, None).unwrap();
        }
        run(accept_transfer("t-gov", &v2)).unwrap();
        assert_eq!(meta("t-gov").unwrap().owner, Some(v2));
        let e = propose_policy_change("t-gov", &alice, PolicyChange::RemoveVoter { principal: v2 }, Vote::Approve, None).unwrap_err();
        assert!(e.contains("dropped"), "{e}");
        assert_eq!(proposals("t-gov").len(), 1, "only k:1 is still pending");

        // A change is proposed by approving it: a rejection of nothing is
        // refused. The k:1 change still pending was v1's, and v1 is no
        // approver since the transfer: the next ballot on it finds no
        // approval that counts and withdraws it.
        let wasm = |i: usize| PolicyChange::WasmDeploy { target: app.to_text(), source_path: format!("{i}.wasm") };
        let e = propose_policy_change("t-gov", &v2, wasm(0), Vote::Reject, None).unwrap_err();
        assert!(e.contains("proposed by approving"), "{e}");
        // A change is kept with the repo while it is pending: its path is
        // no longer than a config's may be.
        let long = PolicyChange::WasmDeploy { target: app.to_text(), source_path: "a".repeat(600) + ".wasm" };
        let e = propose_policy_change("t-gov", &v2, long, Vote::Approve, None).unwrap_err();
        assert!(e.contains("at most 512 bytes"), "{e}");
        // Nor has it a control character in it.
        let split = PolicyChange::WasmDeploy { target: app.to_text(), source_path: "a.wasm\nb.wasm".into() };
        let e = propose_policy_change("t-gov", &v2, split, Vote::Approve, None).unwrap_err();
        assert!(e.contains("control character"), "{e}");
        assert_eq!(proposals("t-gov").len(), 1);
        let (t, _) = propose_policy_change("t-gov", &v2, PolicyChange::RequiredVotes { k: 1 }, Vote::Reject, None).unwrap();
        assert_eq!(t.approvals, 0);
        assert!(proposals("t-gov").is_empty(), "nobody who counts approves it");

        // Each approver holds a bounded number of pending changes, and one
        // at the bound locks nobody else out. Owner v2, voter alice, K = 2.
        for i in 0..=MAX_HELD_PROPOSALS {
            let r = propose_policy_change("t-gov", &alice, wasm(i), Vote::Approve, None);
            if i < MAX_HELD_PROPOSALS {
                assert!(r.is_ok(), "{i}: {r:?}");
            } else {
                assert!(r.unwrap_err().contains("already approves"));
            }
        }
        assert_eq!(proposals("t-gov").len(), MAX_HELD_PROPOSALS);
        assert!(propose_policy_change("t-gov", &v2, wasm(MAX_HELD_PROPOSALS), Vote::Approve, None).is_ok());
        // A ballot on a change already pending is not a new one, and a
        // rejection beside a counting approval leaves it pending.
        let (t, _) = propose_policy_change("t-gov", &alice, wasm(MAX_HELD_PROPOSALS), Vote::Object, Some("no".into())).unwrap();
        assert_eq!((t.approvals, t.objections, t.reached), (1, 1, false));
        assert_eq!(proposals("t-gov").len(), MAX_HELD_PROPOSALS + 1);
        // Withdrawing: alice replaces her sole approval on one with a
        // rejection, so it is dropped, and the slot is hers again.
        let (t, _) = propose_policy_change("t-gov", &alice, wasm(0), Vote::Reject, None).unwrap();
        assert_eq!((t.approvals, t.reached), (0, false));
        assert!(!proposals("t-gov").iter().any(|p| p.change == wasm(0)), "withdrawn");
        assert!(propose_policy_change("t-gov", &alice, wasm(0), Vote::Reject, None).is_err(), "and its ballots went with it");
        assert!(propose_policy_change("t-gov", &alice, wasm(99), Vote::Approve, None).is_ok());
    }

    /// A governed repo's site root is the voters', as its deploy config
    /// is: the root picks which page of an approved tree its users load.
    /// The owner's set_site is refused (an operator's too, as for every
    /// locked change), and a SiteRoot change applies once the git side has
    /// taken it; one it did not take stays pending with its ballots, and
    /// the next approval applies it.
    #[test]
    fn a_governed_repos_site_root_is_a_vote() {
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let (alice, v1, app) = (p(171), p(172), p(173));
        credit(&alice, 10_000_000_000);
        create_repo("t-site-gov", &alice, false).unwrap();
        add_member("t-site-gov", &alice, false, v1, Role::Voter).unwrap();
        set_site("t-site-gov", &alice, false, "site").unwrap();
        assert_eq!(site_root("t-site-gov").as_deref(), Some("site"));
        set_app_canister("t-site-gov", app).unwrap();
        set_required_votes("t-site-gov", &alice, false, 1).unwrap();
        mark_governed("t-site-gov", &alice).unwrap();

        let e = set_site("t-site-gov", &alice, false, "test/fixture").unwrap_err();
        assert!(e.contains("propose_policy_change (SiteRoot)"), "{e}");
        let e = set_site("t-site-gov", &alice, true, "test/fixture").unwrap_err();
        assert!(e.contains("propose_policy_change"), "{e}");
        assert_eq!(site_root("t-site-gov").as_deref(), Some("site"), "unchanged");
        // A root the git side would refuse is refused before any ballot.
        let e = propose_site("t-site-gov", &v1, &"a".repeat(600)).unwrap_err();
        assert!(e.contains("at most 512 bytes"), "{e}");
        let e = propose_site("t-site-gov", &v1, "web\nsite").unwrap_err();
        assert!(e.contains("control character"), "{e}");

        // K = 1: the proposer's approval reaches it, and it applies.
        assert!(propose_site("t-site-gov", &v1, "web").unwrap().reached);
        assert_eq!(site_root("t-site-gov").as_deref(), Some("web"));
        assert!(proposals("t-site-gov").is_empty(), "applied, ballots cleared");

        // The git side does not take it: it stays pending, reached, with
        // its ballots, and the next approval applies it.
        git.inject("set_site", Inject::NotDelivered);
        let e = propose_site("t-site-gov", &v1, "app").unwrap_err();
        assert!(e.contains("stays pending"), "{e}");
        assert_eq!(site_root("t-site-gov").as_deref(), Some("web"));
        let pending = proposals("t-site-gov");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].change, PolicyChange::SiteRoot { root: "app".into() });
        assert!(pending[0].reached);
        assert!(propose_site("t-site-gov", &alice, "app").unwrap().reached);
        assert_eq!(site_root("t-site-gov").as_deref(), Some("app"));
        assert!(proposals("t-site-gov").is_empty());
        crate::to_git::set_test_side(None);
    }

    /// An application of a site root clears the round whose votes it
    /// applied and no other. Two approvals of a reached root can each be
    /// applying it, the change pending while the git side answers; once one
    /// has cleared it, a voter may propose the same root again, a new round
    /// short of its votes, and the other application, landing later, must
    /// leave that round and its ballots be. So must one that starts only
    /// after its round was applied: its ballot's other work (the mirrors'
    /// flush) awaits first.
    #[test]
    fn a_site_roots_application_clears_only_the_round_it_applied() {
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let repo = "t-site-round";
        let (alice, v1, v2, app) = (p(177), p(178), p(179), p(180));
        credit(&alice, 10_000_000_000);
        create_repo(repo, &alice, false).unwrap();
        add_member(repo, &alice, false, v1, Role::Voter).unwrap();
        add_member(repo, &alice, false, v2, Role::Voter).unwrap();
        set_app_canister(repo, app).unwrap();
        set_required_votes(repo, &alice, false, 2).unwrap();
        mark_governed(repo, &alice).unwrap();
        let web = || PolicyChange::SiteRoot { root: "web".into() };

        // Reached, and the git side did not take it: pending, reached.
        assert!(!propose_site(repo, &v1, "web").unwrap().reached);
        git.inject("set_site", Inject::NotDelivered);
        assert!(propose_site(repo, &v2, "web").unwrap_err().contains("stays pending"));
        assert!(proposals(repo)[0].reached);

        // Alice's approval applies it; while its call to the git side is on
        // its way, v1's approval applies it too, and v2 proposes it again.
        git.meanwhile("set_site", move || {
            use futures::FutureExt;
            let (t, apply) = super::propose_policy_change(repo, &v1, web(), Vote::Approve, None).now_or_never().expect("ready").unwrap();
            assert!(t.reached);
            super::apply_site_root(repo, &apply.unwrap()).now_or_never().expect("ready").unwrap();
            assert!(proposals(repo).is_empty(), "applied, by the approval that landed first");
            let (t, _) = super::propose_policy_change(repo, &v2, web(), Vote::Approve, None).now_or_never().expect("ready").unwrap();
            assert!(!t.reached, "a new round, one approval of two");
        });
        assert!(propose_site(repo, &alice, "web").unwrap().reached);
        assert_eq!(site_root(repo).as_deref(), Some("web"));
        let pending = proposals(repo);
        assert_eq!(pending.len(), 1, "the new round stands");
        assert_eq!((pending[0].approvals, pending[0].reached), (1, false));
        assert_eq!(pending[0].ballots.len(), 1);

        // An application that starts after its round was applied and a new
        // one begun does nothing.
        let (t, late) = propose_policy_change(repo, &v1, web(), Vote::Approve, None).unwrap();
        assert!(t.reached);
        assert!(propose_site(repo, &alice, "web").unwrap().reached);
        assert!(proposals(repo).is_empty());
        assert!(!propose_site(repo, &v2, "web").unwrap().reached);
        let asked = git.count("set_site");
        run(super::apply_site_root(repo, &late.unwrap())).unwrap();
        assert_eq!(git.count("set_site"), asked, "nothing to apply: its round was");
        assert_eq!(proposals(repo).len(), 1, "a later round is not the late application's to clear");
        assert_eq!(proposals(repo)[0].approvals, 1);
        crate::to_git::set_test_side(None);
    }

    /// A caller who cannot pay for a repo is refused before the git side
    /// is asked anything: an update the caller pays nothing for should
    /// cost this canister no call and no walk of every repo. A canister
    /// calling create_repo is not filtered at ingress, so this is the only
    /// place that holds it.
    #[test]
    fn creating_a_repo_checks_the_fee_before_asking_the_git_side() {
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let poor = p(174);
        let fee = pricing().create_repo;
        assert!(fee > 0);
        credit(&poor, fee - 1);
        let e = create_repo("t-poor", &poor, false).unwrap_err();
        assert!(e.contains("insufficient balance"), "{e}");
        assert_eq!(git.count("check_new_repo"), 0, "the git side was not asked");
        assert_eq!(balance(&poor), fee - 1);
        credit(&poor, 1);
        create_repo("t-poor", &poor, false).unwrap();
        assert_eq!(balance(&poor), 0);
        crate::to_git::set_test_side(None);
    }

    /// Pending policy changes are kept apart from the repo's record, which
    /// every call on the repo reads, and the rent tick and create_repo read
    /// for every repo: what a repo's approvers propose, up to the cap each,
    /// does not grow it.
    #[test]
    fn pending_policy_changes_are_kept_apart_from_the_repo_record() {
        let alice = p(175);
        let app = p(176);
        credit(&alice, 10_000_000_000);
        create_repo("t-fat", &alice, false).unwrap();
        let voters: Vec<Principal> = (0..7).map(|i| p(180 + i)).collect();
        for v in &voters {
            add_member("t-fat", &alice, false, *v, Role::Voter).unwrap();
        }
        set_required_votes("t-fat", &alice, false, 2).unwrap();
        let small = serde_json::to_vec(&meta("t-fat").unwrap()).unwrap().len();
        let path = |v: usize, i: usize| format!("{v}-{i}-{}.wasm", "a".repeat(480));
        for (n, who) in std::iter::once(&alice).chain(voters.iter()).enumerate() {
            for i in 0..MAX_HELD_PROPOSALS {
                let change = PolicyChange::WasmDeploy { target: app.to_text(), source_path: path(n, i) };
                assert!(!propose_policy_change("t-fat", who, change, Vote::Approve, None).unwrap().0.reached);
            }
        }
        assert_eq!(proposals("t-fat").len(), 8 * MAX_HELD_PROPOSALS);
        let fat = serde_json::to_vec(&meta("t-fat").unwrap()).unwrap().len();
        assert_eq!(fat, small, "the record does not grow with what is proposed");
        // Applied, it leaves the list as it would have left the record.
        let change = PolicyChange::WasmDeploy { target: app.to_text(), source_path: path(0, 0) };
        assert!(propose_policy_change("t-fat", &voters[0], change.clone(), Vote::Approve, None).unwrap().0.reached);
        assert!(!proposals("t-fat").iter().any(|p| p.change == change));
        assert_eq!(proposals("t-fat").len(), 8 * MAX_HELD_PROPOSALS - 1);
    }

    /// A record written before the changes were kept apart still holds its
    /// pending ones: they are listed, ballots and all, and the next ballot
    /// on the repo's changes moves them out of the record.
    #[test]
    fn pending_changes_a_record_still_holds_are_read_and_moved_out() {
        let (alice, v1, v2, x) = (p(190), p(191), p(192), p(193));
        credit(&alice, 10_000_000_000);
        create_repo("t-legacy-pending", &alice, false).unwrap();
        add_member("t-legacy-pending", &alice, false, v1, Role::Voter).unwrap();
        add_member("t-legacy-pending", &alice, false, v2, Role::Voter).unwrap();
        set_required_votes("t-legacy-pending", &alice, false, 2).unwrap();
        let add = PolicyChange::AddVoter { principal: x };
        assert!(!propose_policy_change("t-legacy-pending", &v1, add.clone(), Vote::Approve, None).unwrap().0.reached);
        // As an earlier release wrote it: the change in the record, and
        // nothing kept apart.
        let mut m = meta("t-legacy-pending").unwrap();
        m.proposals = vec![add.clone()];
        crate::records::repo_meta_set("t-legacy-pending", &m);
        crate::kv::remove(&pending_key("t-legacy-pending"));
        let listed = proposals("t-legacy-pending");
        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].change.clone(), listed[0].approvals), (add.clone(), 1));
        // A ballot on another change writes the list: the record's change
        // moves out with it, ballots kept.
        let k = PolicyChange::RequiredVotes { k: 1 };
        propose_policy_change("t-legacy-pending", &v2, k.clone(), Vote::Approve, None).unwrap();
        assert!(meta("t-legacy-pending").unwrap().proposals.is_empty());
        let listed: Vec<PolicyChange> = proposals("t-legacy-pending").into_iter().map(|p| p.change).collect();
        assert_eq!(listed, vec![add.clone(), k]);
        assert!(propose_policy_change("t-legacy-pending", &v2, add, Vote::Approve, None).unwrap().0.reached);
        assert!(has_role(&meta("t-legacy-pending").unwrap(), &x, Role::Voter));
    }

    // --- phase 3 step 8: the flows that await the git side, against one that
    // refuses, does not run, or loses its answer (to_git::flaky) ------------

    use crate::to_git::flaky::{Flaky, Inject};
    use std::rc::Rc;

    /// Creating a repo reserves the name and takes the fee, then asks the
    /// git side: a refusal refunds and releases; a lost answer is asked
    /// again, and the git side's idempotent create makes that safe; an
    /// answer that never comes leaves the name and the fee with the owner,
    /// who finishes later without paying again.
    #[test]
    fn creating_a_repo_settles_what_the_git_side_answers() {
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let alice = p(41);
        let fee = pricing().create_repo;
        credit(&alice, 10 * fee);

        git.inject("create_repo", Inject::Refuse);
        assert!(create_repo("t-flaky", &alice, false).unwrap_err().contains("refused"));
        assert_eq!(balance(&alice), 10 * fee, "refunded");
        assert!(!repo_exists("t-flaky") && !store::repo_exists("t-flaky"));

        git.inject("create_repo", Inject::Lost);
        create_repo("t-flaky", &alice, false).unwrap();
        assert_eq!(balance(&alice), 9 * fee, "one fee");
        assert!(repo_exists("t-flaky") && store::repo_exists("t-flaky"));
        assert_eq!(git.count("create_repo"), 3, "refused, lost, asked again");
        assert_eq!(meta("t-flaky").unwrap().owner, Some(alice));
        assert!(crate::mirror::may_write("t-flaky", &alice, false).is_ok(), "mirrored once created");

        for _ in 0..CREATE_ASKS {
            git.inject("create_repo", Inject::Lost);
        }
        let e = create_repo("t-kept", &alice, false).unwrap_err();
        assert!(e.contains("kept"), "{e}");
        assert_eq!(balance(&alice), 8 * fee, "the fee is kept with the name");
        assert!(!repo_exists("t-kept") && store::repo_exists("t-kept"), "created, answer lost");
        assert!(!repo_exists("t-kept"), "reserved, not recorded");
        let bob = p(42);
        credit(&bob, fee);
        assert!(create_repo("t-kept", &bob, false).unwrap_err().contains("reserved"));
        assert_eq!(balance(&bob), fee);
        create_repo("t-kept", &alice, false).unwrap();
        assert_eq!(balance(&alice), 8 * fee, "no second fee");
        assert_eq!(meta("t-kept").unwrap().owner, Some(alice));
        assert!(store::repo_exists("t-kept"));
        assert!(create_repo("t-kept", &alice, false).unwrap_err().contains("already exists"));

        // The question before the fee: unanswered, nothing is charged or
        // reserved, and the next call starts over.
        git.inject("check_new_repo", Inject::Lost);
        assert!(create_repo("t-unasked", &alice, false).unwrap_err().contains("nothing was charged"));
        assert_eq!(balance(&alice), 8 * fee);
        create_repo("t-unasked", &alice, false).unwrap();
        assert_eq!(balance(&alice), 7 * fee);
        crate::to_git::set_test_side(None);
    }

    /// A deposit under the minimum is refused, one at it is not.
    #[test]
    fn a_deposit_has_a_minimum() {
        assert!(check_deposit(0).unwrap_err().contains("attach at least 100000000 cycles"));
        assert!(check_deposit(u128::from(MIN_DEPOSIT) - 1).is_err());
        assert_eq!(check_deposit(u128::from(MIN_DEPOSIT)), Ok(()));
        assert_eq!(check_deposit(u128::MAX), Ok(()));
    }

    /// An EVM action costs cycles for its signature and outcalls alone;
    /// its gas is the gas balance's, with a markup a table stored or sent
    /// before it existed reads as the default, and the table served says.
    #[test]
    fn the_gas_markup_defaults_and_a_table_without_it_reads() {
        let before = pricing();
        assert_eq!(before.gas_markup_bps, Some(DEFAULT_GAS_MARKUP_BPS));
        // A table stored with the old evm_gas rate still reads; the rate is gone.
        let old: Pricing = serde_json::from_str(
            r#"{"create_repo":1,"push_base":2,"push_per_byte":3,"rent_per_byte_year":4,"evm_action":5,"ic_deploy":6,"evm_gas":7}"#,
        )
        .unwrap();
        assert_eq!(old.gas_markup_bps, None);
        set_pricing(old);
        assert_eq!(pricing().gas_markup_bps, Some(DEFAULT_GAS_MARKUP_BPS), "always given on the way out");
        set_pricing(Pricing { gas_markup_bps: Some(250), ..before.clone() });
        assert_eq!(gas_markup_bps(), 250);
        assert!(check_pricing(&Pricing { gas_markup_bps: Some(MAX_GAS_MARKUP_BPS), ..before.clone() }).is_ok());
        let e = check_pricing(&Pricing { gas_markup_bps: Some(MAX_GAS_MARKUP_BPS + 1), ..before.clone() }).unwrap_err();
        assert!(e.contains("basis points"), "{e}");
        assert_eq!(pricing().float_target_txs, Some(DEFAULT_FLOAT_TARGET_TXS));
        let bad = Pricing { float_target_txs: Some(10), float_floor_txs: Some(11), ..before.clone() };
        assert!(check_pricing(&bad).unwrap_err().contains("at most its target"));
        assert!(check_pricing(&Pricing { float_target_txs: Some(0), float_floor_txs: Some(0), ..before.clone() }).is_err());
        assert!(check_pricing(&Pricing { float_target_txs: Some(10), float_floor_txs: Some(10), ..before.clone() }).is_ok());
        set_pricing(before);
    }

    /// Resolvers that find, at each of two, the TXT records of a table of
    /// (domain, text), and count the lookups.
    struct Proofs(Vec<(&'static str, &'static str)>, std::cell::Cell<usize>);

    impl crate::dns_proof::Dns for Proofs {
        fn resolvers(&self) -> Vec<&'static str> {
            vec!["https://one.example/q", "https://two.example/q"]
        }
        fn cost(&self) -> u64 {
            1_000
        }
        async fn txt(&self, _base: &'static str, name: &str) -> Result<crate::dns_proof::Lookup, String> {
            self.1.set(self.1.get() + 1);
            let txt: Vec<String> = self.0.iter().filter(|(d, _)| ic_git_types::domains::proof_name(d) == name).map(|(_, t)| t.to_string()).collect();
            Ok(crate::dns_proof::Lookup { status: if txt.is_empty() { 3 } else { 0 }, txt })
        }
    }

    /// One rule for who pays (`paying`): a repo behind on its rent is
    /// refused every charge, and nothing is taken. Naming a site's
    /// domains had lost the rule until 2026-12, as funding an app
    /// canister had (apps.rs, through `charge_action`). A refused push's
    /// fee is the one thing still taken: that work is done.
    #[test]
    fn a_repo_behind_on_rent_is_refused_every_charge() {
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let (alice, op) = (p(211), p(212));
        credit(&alice, 10_000_000_000);
        create_repo("t-behind", &alice, false).unwrap();
        run(crate::to_git::set_site("t-behind", String::new())).unwrap().unwrap();
        let mut m = meta("t-behind").unwrap();
        m.delinquent = true;
        save_meta("t-behind", &m);
        let dns = Proofs(vec![("t-behind.example", "t-behind")], Default::default());
        let name = |who: &Principal, operator: bool| run(super::set_site_domains_with(&dns, "t-behind", who, operator, vec!["t-behind.example".to_string()]));
        let before = balance(&alice);
        let refusals = [
            charge("t-behind", PushCharge { bytes: 10, ..PushCharge::default() }),
            charge_action("t-behind", 5, "an install").map(drop),
            covers_action("t-behind", 5, "an install").map(drop),
            charge_copy("t-behind", 1, 10),
            name(&alice, false),
        ];
        for r in refusals {
            let e = r.unwrap_err();
            assert!(e.contains("behind on storage rent"), "{e}");
        }
        assert_eq!((balance(&alice), dns.1.get()), (before, 0), "nothing taken, nothing looked up");
        assert_eq!(git.count("set_site_domains"), 0);

        charge("t-behind", PushCharge { bytes: 10, refused: true, ..PushCharge::default() }).unwrap();
        assert!(balance(&alice) < before, "a refused push's work is done, and paid for");
        // An operator's own call is this canister's to pay for, and goes on.
        let before = balance(&alice);
        name(&op, true).unwrap();
        assert_eq!(balance(&alice), before);

        let mut m = meta("t-behind").unwrap();
        m.delinquent = false;
        save_meta("t-behind", &m);
        charge_action("t-behind", 5, "an install").unwrap();
        charge_copy("t-behind", 1, 10).unwrap();
        assert!(balance(&alice) < before - 5);
    }

    /// Naming a site's domains is the owner's to pay for, at a push's
    /// base fee, into the git canister's pool, and the lookups of the
    /// names it adds: a list longer than a site may have, or with a name
    /// that is no domain, is refused before the fee or the call, a refusal
    /// and an undelivered call are refunded the fee, a lost answer keeps
    /// it, and an operator's call is free.
    #[test]
    fn naming_a_sites_domains_is_charged_and_bounded() {
        use ic_git_types::git_side::MAX_SITE_DOMAINS;
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let (alice, op) = (p(46), p(47));
        credit(&alice, 10_000_000_000);
        create_repo("t-domains", &alice, false).unwrap();
        run(crate::to_git::set_site("t-domains", String::new())).unwrap().unwrap();
        let fee = pricing().push_base;
        let dns = Proofs(vec![("t-domains.example", "t-domains")], Default::default());
        let name = |repo: &str, who: &Principal, operator: bool, domains: &[&str]| {
            run(super::set_site_domains_with(&dns, repo, who, operator, domains.iter().map(|d| d.to_string()).collect()))
        };
        let (before, pool) = (balance(&alice), crate::funding::pool());

        let e = name("t-domains", &p(48), false, &["t-domains.example"]).unwrap_err();
        assert!(e.contains("does not own"), "{e}");
        let many = vec!["not a domain"; MAX_SITE_DOMAINS + 1];
        assert!(name("t-domains", &alice, false, &many).unwrap_err().contains("at most"));
        // A name that is no domain is refused here, by the git side's rule.
        assert!(name("t-domains", &alice, false, &["x.icp0.io"]).unwrap_err().contains("own domains"));
        assert_eq!(git.count("set_site_domains"), 0, "refused before the git side is asked");
        assert_eq!((balance(&alice), dns.1.get()), (before, 0), "and before anything is looked up");

        name("t-domains", &alice, false, &["T-Domains.Example."]).unwrap();
        assert_eq!(dns.1.get(), 2, "the name it adds, at both resolvers");
        assert_eq!(balance(&alice), before - fee - 2_000);
        assert_eq!(crate::funding::pool(), pool + fee, "git-side work funds the git canister; the lookups were this canister's");
        let paid = before - fee - 2_000;

        // What the git side refuses costs no fee, and neither does a call
        // that did not reach it.
        git.inject("set_site_domains", Inject::Refuse);
        assert!(name("t-domains", &alice, false, &[]).unwrap_err().contains("refused"));
        git.inject("set_site_domains", Inject::NotDelivered);
        assert!(name("t-domains", &alice, false, &[]).unwrap_err().contains("nothing but the lookups was charged"));
        assert_eq!((balance(&alice), crate::funding::pool()), (paid, pool + fee));

        // A lost answer was work all the same.
        git.inject("set_site_domains", Inject::Lost);
        assert!(name("t-domains", &alice, false, &[]).unwrap_err().contains("the fee is kept"));
        assert_eq!((balance(&alice), crate::funding::pool()), (paid - fee, pool + 2 * fee));

        // An operator's call is not the owner's to pay for.
        name("t-domains", &op, true, &["t-domains.example"]).unwrap();
        assert_eq!((balance(&alice), crate::funding::pool()), (paid - fee, pool + 2 * fee));

        // No balance, no change.
        let a = account(&alice);
        debit(&alice, a.balance, "test").unwrap();
        assert!(name("t-domains", &alice, false, &[]).unwrap_err().contains("insufficient balance"));
        assert_eq!(git.count("set_site_domains"), 5);
        crate::to_git::set_test_side(None);
    }

    /// A name a list adds is the site's only with its proof, an operator's
    /// call included; a name the site holds already keeps its place
    /// without one, and taking names off needs none. A name not proven
    /// refuses the whole list and costs the lookups made, not the fee.
    #[test]
    fn a_domain_a_list_adds_needs_its_proof() {
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let (bob, op) = (p(56), p(57));
        credit(&bob, 10_000_000_000);
        create_repo("t-proof", &bob, false).unwrap();
        let fee = pricing().push_base;
        let dns = Proofs(vec![("mine.example", "t-proof"), ("both.example", "other"), ("both.example", "t-proof"), ("theirs.example", "other")], Default::default());
        let name = |who: &Principal, operator: bool, domains: &[&str]| {
            run(super::set_site_domains_with(&dns, "t-proof", who, operator, domains.iter().map(|d| d.to_string()).collect()))
        };
        let held = || run(crate::to_git::site_domains("t-proof")).unwrap();

        // No site yet: nothing to name domains for, and nothing charged.
        let before = balance(&bob);
        assert!(name(&bob, false, &["mine.example"]).unwrap_err().contains("set_site first"));
        assert_eq!((balance(&bob), dns.1.get()), (before, 0));
        run(crate::to_git::set_site("t-proof", String::new())).unwrap().unwrap();

        // A record that reads another repo's name, or none, proves nothing.
        let e = name(&bob, false, &["theirs.example"]).unwrap_err();
        assert!(e.contains("theirs.example is not shown to be this site's") && e.contains("_ic-git.theirs.example"), "{e}");
        assert_eq!(balance(&bob), before - 2_000, "the lookups made are paid for, the fee is not");
        assert_eq!(held(), Some(vec![]));
        let e = name(&op, true, &["theirs.example"]).unwrap_err();
        assert!(e.contains("is not shown to be this site's"), "an operator proves a name as an owner does: {e}");
        assert_eq!(balance(&bob), before - 2_000, "and pays nothing");

        name(&bob, false, &["mine.example", "both.example"]).unwrap();
        assert_eq!(held(), Some(vec!["mine.example".to_string(), "both.example".to_string()]));
        let spent = before - 2_000 - fee - 4_000;
        assert_eq!(balance(&bob), spent);

        // The names held are not looked up again; the asking ends at the
        // first name not proven, and the lookups not made are refunded.
        let looked = dns.1.get();
        let e = name(&bob, false, &["mine.example", "theirs.example", "nope.example"]).unwrap_err();
        assert!(e.contains("theirs.example"), "{e}");
        assert_eq!(dns.1.get(), looked + 2, "only theirs.example, at both");
        assert_eq!(balance(&bob), spent - 2_000);
        assert_eq!(held(), Some(vec!["mine.example".to_string(), "both.example".to_string()]), "a refused list changes nothing");

        // Taking names off, and keeping what is held, looks nothing up.
        name(&bob, false, &["both.example"]).unwrap();
        assert_eq!(dns.1.get(), looked + 2);
        assert_eq!(held(), Some(vec!["both.example".to_string()]));

        // A read that fails charges nothing.
        git.inject("site_domains", Inject::NotDelivered);
        let now = balance(&bob);
        assert!(name(&bob, false, &["mine.example"]).unwrap_err().contains("could not be read"));
        assert_eq!(balance(&bob), now);
        crate::to_git::set_test_side(None);
    }

    /// A domain a site holds does not move by its DNS proof alone, and a
    /// name under it is not another account's to name (`may_name`): the
    /// proof says who holds the DNS today, which a hijacker does. Within
    /// one account it moves with its proof, in the one call: the names
    /// the authority proved go to the git side with the list, and only
    /// those are taken. An operator's call moves it too, proven as any.
    /// Once its holder has given it up it is anyone's to prove. A name
    /// the site held when its list was read is not looked up again, so
    /// one another site takes before the list lands is not taken back:
    /// the list is refused, and its fee refunded.
    #[test]
    fn a_held_domain_moves_with_its_proof_and_only_with_it() {
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let (ann, ben) = (p(76), p(77));
        for (who, repo) in [(&ann, "t-mv-a"), (&ben, "t-mv-b"), (&ann, "t-mv-c")] {
            credit(who, 10_000_000_000);
            create_repo(repo, who, false).unwrap();
            run(crate::to_git::set_site(repo, String::new())).unwrap().unwrap();
        }
        let fee = pricing().push_base;
        let held = |repo: &str| run(crate::to_git::site_domains(repo)).unwrap().unwrap();
        let name_as = |dns: &Proofs, repo: &str, who: &Principal, operator: bool, domains: &[&str]| {
            run(super::set_site_domains_with(dns, repo, who, operator, domains.iter().map(|d| d.to_string()).collect()))
        };
        let name = |dns: &Proofs, repo: &str, who: &Principal, domains: &[&str]| name_as(dns, repo, who, false, domains);
        let ann_dns = Proofs(vec![("app.example", "t-mv-a"), ("www.app.example", "t-mv-a"), ("y.app.example", "t-mv-a"), ("new.example", "t-mv-a")], Default::default());
        name(&ann_dns, "t-mv-a", &ann, &["app.example", "www.app.example"]).unwrap();

        // Another account's site, with the domain's proof: refused before
        // anything is looked up or charged, the domain and a name under it.
        let ben_dns = Proofs(vec![("app.example", "t-mv-b"), ("x.app.example", "t-mv-b")], Default::default());
        let (before, calls) = (balance(&ben), git.count("set_site_domains"));
        let e = name(&ben_dns, "t-mv-b", &ben, &["app.example"]).unwrap_err();
        assert!(e.contains("\"app.example\" is held by t-mv-a, a site of another account"), "{e}");
        let e = name(&ben_dns, "t-mv-b", &ben, &["x.app.example"]).unwrap_err();
        assert!(e.contains("\"x.app.example\" is under \"app.example\", which t-mv-a holds"), "{e}");
        assert_eq!(held("t-mv-a"), ["app.example", "www.app.example"]);
        assert!(held("t-mv-b").is_empty());
        assert_eq!((balance(&ben), git.count("set_site_domains")), (before, calls), "nothing charged, nothing sent");

        // Whose the domain is could not be read: refused, nothing charged.
        git.inject("domain_site", Inject::NotDelivered);
        let e = name(&ben_dns, "t-mv-b", &ben, &["other.example"]).unwrap_err();
        assert!(e.contains("whose other.example is could not be read"), "{e}");
        assert_eq!(balance(&ben), before);

        // A site of the holder's account: a record that reads the
        // holder's name proves nothing for it.
        let ann_before = balance(&ann);
        let e = name(&ann_dns, "t-mv-c", &ann, &["app.example"]).unwrap_err();
        assert!(e.contains("app.example is not shown to be this site's"), "{e}");
        assert_eq!(held("t-mv-a"), ["app.example", "www.app.example"]);
        assert_eq!(balance(&ann), ann_before - 2_000);

        // One that reads its own: the domain moves, in the one call, paid
        // for as any change of the taker's domains is.
        let c_dns = Proofs(vec![("app.example", "t-mv-c")], Default::default());
        let ann_before = balance(&ann);
        let calls = git.count("set_site_domains");
        name(&c_dns, "t-mv-c", &ann, &["app.example"]).unwrap();
        assert_eq!(git.count("set_site_domains"), calls + 1);
        assert_eq!(held("t-mv-c"), ["app.example"]);
        assert_eq!(held("t-mv-a"), ["www.app.example"], "the holder keeps the rest");
        assert_eq!(balance(&ann), ann_before - fee - 2_000);
        // ...and a name under it is the account's other site's to name.
        name(&ann_dns, "t-mv-a", &ann, &["www.app.example", "y.app.example"]).unwrap();
        assert_eq!(held("t-mv-a"), ["www.app.example", "y.app.example"]);

        // An operator's call moves it to another account's site, with
        // the proof and not without it, and charges nobody.
        let nothing = Proofs(vec![], Default::default());
        let e = name_as(&nothing, "t-mv-b", &ann, true, &["app.example"]).unwrap_err();
        assert!(e.contains("app.example is not shown to be this site's"), "{e}");
        let (ann_before, ben_before) = (balance(&ann), balance(&ben));
        name_as(&ben_dns, "t-mv-b", &ann, true, &["app.example"]).unwrap();
        assert_eq!(held("t-mv-b"), ["app.example"]);
        assert!(held("t-mv-c").is_empty());
        assert_eq!((balance(&ann), balance(&ben)), (ann_before, ben_before));

        // Given up by its holder, it is the first site's to prove it.
        name(&nothing, "t-mv-b", &ben, &[]).unwrap();
        name(&c_dns, "t-mv-c", &ann, &["app.example"]).unwrap();
        assert_eq!(held("t-mv-c"), ["app.example"]);

        // ann's list keeps www.app.example, held when it is read, and adds
        // new.example; another site takes www.app.example while the list
        // is on its way. It lands refused: www.app.example was not proven
        // for it.
        git.meanwhile("set_site_domains", || {
            ic_git_git::site::set_domains("t-mv-b", vec!["www.app.example".into()], vec!["www.app.example".into()]).unwrap();
        });
        let ann_before = balance(&ann);
        let e = name(&ann_dns, "t-mv-a", &ann, &["www.app.example", "new.example"]).unwrap_err();
        assert!(e.contains("\"www.app.example\" is held by t-mv-b"), "{e}");
        assert_eq!(held("t-mv-b"), ["www.app.example"]);
        assert_eq!(held("t-mv-a"), ["y.app.example"]);
        assert_eq!(balance(&ann), ann_before - 2_000, "the lookups of new.example made, the fee refunded");

        // A domain nobody holds, above a name another account's site
        // holds: its proof alone does not name it, or whoever took the
        // domain's DNS over would hold every name under it from then on,
        // and that site could name no other. Refused before anything is
        // looked up or charged. The holder's own account names it, and
        // an operator may.
        let above_dns = Proofs(vec![("a.zone.example", "t-mv-a"), ("zone.example", "t-mv-b"), ("zone.example", "t-mv-c")], Default::default());
        name(&above_dns, "t-mv-a", &ann, &["y.app.example", "a.zone.example"]).unwrap();
        let (before, calls) = (balance(&ben), git.count("set_site_domains"));
        let e = name(&above_dns, "t-mv-b", &ben, &["www.app.example", "zone.example"]).unwrap_err();
        assert!(e.contains("\"zone.example\" is above \"a.zone.example\", which t-mv-a holds, a site of another account"), "{e}");
        assert_eq!((balance(&ben), git.count("set_site_domains")), (before, calls), "nothing charged, nothing sent");
        assert_eq!(held("t-mv-b"), ["www.app.example"]);
        name(&above_dns, "t-mv-c", &ann, &["app.example", "zone.example"]).unwrap();
        assert_eq!(held("t-mv-c"), ["app.example", "zone.example"]);
        name(&above_dns, "t-mv-c", &ann, &["app.example"]).unwrap();
        // A list of sites under the domain that is full may leave one
        // out: not shown to be all of one account, so an operator's.
        let full = ic_git_types::git_side::DomainSite { below: Some(vec![ic_git_types::git_side::DomainUnder { domain: "a.zone.example".into(), repo: "t-mv-a".into() }; ic_git_types::git_side::MAX_DOMAINS_BELOW]), ..Default::default() };
        let m = meta("t-mv-c").unwrap();
        assert!(may_name("t-mv-c", &m, false, "zone.example", &full).unwrap_err().contains("too many to be shown to be all of one account"));
        assert!(may_name("t-mv-c", &m, true, "zone.example", &full).is_ok());
        name_as(&above_dns, "t-mv-b", &ben, true, &["www.app.example", "zone.example"]).unwrap();
        assert_eq!(held("t-mv-b"), ["www.app.example", "zone.example"]);
        crate::to_git::set_test_side(None);
    }

    /// Whose a name is is judged before its proof is looked up, and other
    /// calls land while it is: the judgment must still hold when the list
    /// does. A free domain another account names meanwhile, or a domain
    /// above it, stays that account's; and a repo that changes owner
    /// meanwhile, the holder's or the one naming, is judged as it is then.
    /// Refused so, a list is refunded its fee and not its lookups.
    #[test]
    fn a_domain_is_judged_as_it_is_when_the_list_lands() {
        /// Every proof is found, and `then` happens during the first lookup.
        struct During(&'static str, std::cell::RefCell<Option<Box<dyn FnOnce()>>>);
        impl crate::dns_proof::Dns for During {
            fn resolvers(&self) -> Vec<&'static str> {
                vec!["https://one.example/q"]
            }
            fn cost(&self) -> u64 {
                1_000
            }
            async fn txt(&self, _base: &'static str, _name: &str) -> Result<crate::dns_proof::Lookup, String> {
                if let Some(then) = self.1.borrow_mut().take() {
                    then();
                }
                Ok(crate::dns_proof::Lookup { status: 0, txt: vec![self.0.into()] })
            }
        }
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let (ann, ben) = (p(78), p(79));
        for (who, repo) in [(&ann, "t-rc-a"), (&ben, "t-rc-b"), (&ann, "t-rc-c")] {
            credit(who, 10_000_000_000);
            create_repo(repo, who, false).unwrap();
            run(crate::to_git::set_site(repo, String::new())).unwrap().unwrap();
        }
        let held = |repo: &str| run(crate::to_git::site_domains(repo)).unwrap().unwrap();
        let name = |repo: &'static str, who: &Principal, operator: bool, domain: &str, then: Box<dyn FnOnce()>| {
            let dns = During(repo, std::cell::RefCell::new(Some(then)));
            run(super::set_site_domains_with(&dns, repo, who, operator, vec![domain.to_string()]))
        };
        let nothing = || Box::new(|| ()) as Box<dyn FnOnce()>;
        // The whole of ann's call, made while ben's waits on its lookup.
        let anns = |domain: &'static str| {
            Box::new(move || {
                let dns = During("t-rc-a", std::cell::RefCell::new(None));
                let ann = p(78);
                let call = super::set_site_domains_with(&dns, "t-rc-a", &ann, false, vec![domain.to_string()]);
                assert_eq!(futures::FutureExt::now_or_never(call), Some(Ok(())));
            }) as Box<dyn FnOnce()>
        };

        // Both name one free domain: the first to land keeps it.
        let before = balance(&ben);
        let e = name("t-rc-b", &ben, false, "race.example", anns("race.example")).unwrap_err();
        assert!(e.contains("\"race.example\", or a domain above or under it, changed hands"), "{e}");
        assert_eq!((held("t-rc-a"), held("t-rc-b")), (vec!["race.example".to_string()], vec![]));
        assert_eq!(balance(&ben), before - 1_000, "the lookup made is paid for, the fee is not");

        // A name under a domain another account names meanwhile.
        let e = name("t-rc-b", &ben, false, "x.over.example", anns("over.example")).unwrap_err();
        assert!(e.contains("\"x.over.example\", or a domain above or under it, changed hands"), "{e}");
        assert!(held("t-rc-b").is_empty());

        // An operator's call may name a domain whoever holds it.
        name("t-rc-b", &ann, true, "op.example", anns("op.example")).unwrap();
        assert_eq!((held("t-rc-a"), held("t-rc-b")), (vec![], vec!["op.example".to_string()]));

        // The holder goes to another account while its old one moves the
        // domain to a site it kept.
        name("t-rc-a", &ann, false, "kept.example", nothing()).unwrap();
        let give = |repo: &'static str, to: Principal| {
            Box::new(move || {
                let mut m = super::meta(repo).unwrap();
                m.owner = Some(to);
                super::save_meta(repo, &m);
            }) as Box<dyn FnOnce()>
        };
        let (before, sent) = (balance(&ann), git.count("set_site_domains"));
        let e = name("t-rc-c", &ann, false, "kept.example", give("t-rc-a", ben)).unwrap_err();
        assert!(e.contains("\"kept.example\" is held by t-rc-a, a site of another account"), "{e}");
        assert_eq!(held("t-rc-a"), ["kept.example"]);
        // ...and so does the repo naming: its old owner names nothing for it.
        let e = name("t-rc-c", &ann, false, "late.example", give("t-rc-c", ben)).unwrap_err();
        assert!(e.contains("does not own repo t-rc-c"), "{e}");
        assert!(held("t-rc-c").is_empty());
        assert_eq!((balance(&ann), git.count("set_site_domains")), (before - 2_000, sent), "only the lookups are paid for, and nothing is sent");
        crate::to_git::set_test_side(None);
    }

    /// While one change of a site's domains waits on its lookups, another
    /// of the same site's is refused: what the first read of the site could
    /// change before it lands. Once it has landed, the next is taken.
    #[test]
    fn a_change_waiting_on_its_lookups_holds_the_sites_turn() {
        use futures::task::LocalSpawnExt;
        struct Slow(std::cell::RefCell<Option<futures::channel::oneshot::Receiver<()>>>);
        impl crate::dns_proof::Dns for Slow {
            fn resolvers(&self) -> Vec<&'static str> {
                vec!["https://one.example/q"]
            }
            fn cost(&self) -> u64 {
                0
            }
            async fn txt(&self, _base: &'static str, _name: &str) -> Result<crate::dns_proof::Lookup, String> {
                let wait = self.0.borrow_mut().take();
                if let Some(wait) = wait {
                    let _ = wait.await;
                }
                Ok(crate::dns_proof::Lookup { status: 0, txt: vec!["t-turn2".into()] })
            }
        }
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let carol = p(66);
        credit(&carol, 10_000_000_000);
        create_repo("t-turn2", &carol, false).unwrap();
        run(crate::to_git::set_site("t-turn2", String::new())).unwrap().unwrap();
        let (go, wait) = futures::channel::oneshot::channel();
        let slow = Rc::new(Slow(std::cell::RefCell::new(Some(wait))));
        let mut pool = futures::executor::LocalPool::new();
        let first = {
            let slow = slow.clone();
            pool.spawner()
                .spawn_local_with_handle(async move { super::set_site_domains_with(&*slow, "t-turn2", &carol, false, vec!["a.example".into()]).await })
                .unwrap()
        };
        pool.run_until_stalled();
        let e = run(super::set_site_domains_with(&*slow, "t-turn2", &carol, false, vec![])).unwrap_err();
        assert!(e.contains("another call is changing the domains of t-turn2"), "{e}");
        go.send(()).unwrap();
        assert_eq!(pool.run_until(first), Ok(()));
        assert_eq!(run(crate::to_git::site_domains("t-turn2")).unwrap(), Some(vec!["a.example".to_string()]));
        assert_eq!(run(super::set_site_domains_with(&*slow, "t-turn2", &carol, false, vec![])), Ok(()), "then the next is taken");
        crate::to_git::set_test_side(None);
    }

    /// One change of a site's domains at a time, so the names a list adds
    /// are proven against what the site holds when it lands.
    #[test]
    fn one_change_of_a_sites_domains_at_a_time() {
        let turn = super::domains_turn("t-turn").unwrap();
        let e = super::domains_turn("t-turn").err().unwrap();
        assert!(e.contains("another call is changing the domains"), "{e}");
        assert!(super::domains_turn("t-other").is_ok(), "another repo's is its own");
        drop(turn);
        assert!(super::domains_turn("t-turn").is_ok());
    }

    /// A push's charge, and a rent tick that moves a repo's clock, write
    /// the record and mark no mirror: nothing mirrored reads what they
    /// change. A tick that leaves a repo behind changes who its push
    /// policy says pays, and marks it. The git side's charge holds the
    /// payer it names to who pays on the same read (`charge_named`).
    #[test]
    fn counts_are_saved_without_marks_and_a_repo_behind_is_marked() {
        use crate::mirrors;
        const DAY: u64 = 24 * 3600 * 1_000_000_000;
        let owner = p(71);
        let bytes = 64 * 1024 * 1024;
        let c = PushCharge { bytes, read: 0, payer: Some(owner), refused: false, job: 0 };
        let pr = pricing();
        credit(&owner, pr.create_repo + 2 * push_cover(&pr).charge_job(bytes, 0, 0));
        create_repo("t-counts", &owner, false).unwrap();
        run(mirrors::flush_all());

        charge_named("t-counts", c).unwrap();
        assert_eq!(meta("t-counts").unwrap().storage_bytes, bytes);
        assert!(mirrors::pending("t-counts").is_empty(), "named as it is, and only the count changed");
        charge_named("t-counts", PushCharge { payer: None, ..c }).unwrap();
        assert_eq!(meta("t-counts").unwrap().storage_bytes, 2 * bytes);
        assert_eq!(mirrors::pending("t-counts"), vec![Mirror::PushPolicy], "nobody named, and the owner pays");
        assert_eq!(charge_named("t-none", c), Err("no such repo: t-none".to_string()));
        run(mirrors::flush_all());

        // The balance pays some of a month's rent: the repo is behind, and
        // its policy says so.
        let month = rent_due(&pr, 2 * bytes, 0, 30 * DAY);
        assert!(month > 1, "the test's bytes owe rent");
        credit(&owner, month / 2 - balance(&owner));
        run(mirrors::flush_all());
        crate::clock::set_test_now(now_ns() + 30 * DAY);
        charge_rent_all();
        let m = meta("t-counts").unwrap();
        assert!(m.delinquent && balance(&owner) == 0);
        assert_eq!(mirrors::pending("t-counts"), vec![Mirror::PushPolicy]);
        index_people_once();
        assert_eq!(repos_of(&owner), ["t-counts"], "the indexes as they were");
        run(mirrors::flush_all());

        // Paid up, it is behind no longer, and the policy says that; a
        // tick after it moves the clock alone, and marks nothing.
        credit(&owner, 10 * month);
        run(mirrors::flush_all());
        charge_rent_all();
        assert!(!meta("t-counts").unwrap().delinquent);
        assert_eq!(mirrors::pending("t-counts"), vec![Mirror::PushPolicy]);
        run(mirrors::flush_all());
        crate::clock::set_test_now(now_ns() + DAY);
        let had = balance(&owner);
        charge_rent_all();
        assert!(balance(&owner) < had && meta("t-counts").unwrap().rent_paid_to_ns == now_ns());
        assert!(mirrors::pending("t-counts").is_empty());
    }

    /// A create_repo whose reservation another call settled while it
    /// waited takes that settlement: the repo is the owner's once, and
    /// the fee is neither charged nor refunded again, whatever this
    /// call's answer says.
    #[test]
    fn a_creation_settled_meanwhile_is_not_settled_again() {
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let alice = p(43);
        let fee = pricing().create_repo;
        credit(&alice, 10 * fee);
        // The other call's answer comes first and settles the name, while
        // this one's create_repo is on its way.
        let settled_meanwhile = |name: &'static str| {
            git.meanwhile("create_repo", move || {
                let r = reservation(name).expect("reserved while asked");
                crate::kv::remove(&reservation_key(name));
                save_meta(name, &RepoMeta::new(Some(r.owner), Some(r.label), now_ns()));
            })
        };

        settled_meanwhile("t-meanwhile");
        create_repo("t-meanwhile", &alice, false).unwrap();
        assert_eq!(balance(&alice), 9 * fee, "one fee");
        assert_eq!(meta("t-meanwhile").unwrap().owner, Some(alice));

        settled_meanwhile("t-meanwhile-2");
        git.inject("create_repo", Inject::Refuse);
        create_repo("t-meanwhile-2", &alice, false).unwrap();
        assert_eq!(balance(&alice), 8 * fee, "the other call's settlement stands: no refund");
        assert_eq!(meta("t-meanwhile-2").unwrap().owner, Some(alice));
        crate::to_git::set_test_side(None);
    }

    /// The label a repo takes is the one its name maps to, made here, and
    /// one no repo or reservation here holds, whatever the git side says
    /// (audit item 7). Nothing is charged for a name refused for it.
    #[test]
    fn a_repo_takes_no_label_the_git_side_gives() {
        let owner = p(49);
        let fee = pricing().create_repo;
        credit(&owner, 10 * fee);
        create_repo("t-victim", &owner, false).unwrap();
        crate::kv::set_json(&reservation_key("t-waiting"), &Reservation { owner, fee: 0, label: "t-waiting".into() });
        // A git side that takes every name, under the label it is told
        // to give, then under the one the name maps to: one that would
        // hand a new repo another repo's name in the name service.
        let git = Rc::new(Flaky::new());
        *git.labels.borrow_mut() = Some(Box::new(|_| "t-victim".into()));
        crate::to_git::set_test_side(Some(git.clone()));
        let before = balance(&owner);

        let e = create_repo("t-thief", &owner, false).unwrap_err();
        assert!(e.contains("gave 't-thief' the label 't-victim', not 't-thief'"), "{e}");
        *git.labels.borrow_mut() = Some(Box::new(|name| ic_git_types::labels::repo_label(name).unwrap()));
        for (name, holder) in [("T_Victim", "t-victim"), ("T.Waiting", "t-waiting")] {
            let e = create_repo(name, &owner, false).unwrap_err();
            assert!(e.contains(&format!("which repo '{holder}' already holds")), "{e}");
            assert!(reservation(name).is_none() && !repo_exists(name));
        }
        assert!(reservation("t-thief").is_none() && !repo_exists("t-thief"));
        assert_eq!(balance(&owner), before, "nothing charged");

        create_repo("t-honest", &owner, false).unwrap();
        assert_eq!(meta("t-honest").unwrap().label.as_deref(), Some("t-honest"));
        crate::to_git::set_test_side(None);
    }

    /// The commits a repo counts ballots for have an end. When the list is
    /// full a ballot on a new commit asks the git side where each stands,
    /// and is not cast unanswered; the list keeps the approved commits
    /// nearest the deploy branch's tip and the others with the newest
    /// ballots, and drops what no ref reaches. The ballots themselves stay
    /// on record, and a commit that left is counted again with its next.
    #[test]
    fn the_commits_counted_have_an_end() {
        use crate::mirror;
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let alice = p(43);
        credit(&alice, 10_000_000_000);
        let repo = "t-counted";
        create_repo(repo, &alice, false).unwrap();
        set_required_votes(repo, &alice, false, 1).unwrap();
        let commit = |tag: &str, parent: Option<store::Oid>| {
            let tree = store::put_object(store::ObjectType::Tree, b"");
            let parent = parent.map_or(String::new(), |p| format!("parent {}\n", store::oid_hex(&p)));
            store::put_object(store::ObjectType::Commit, format!("tree {}\n{parent}\n{repo} {tag}\n", store::oid_hex(&tree)).as_bytes())
        };
        // A branch of `n` commits, each given a ballot as it is pushed.
        let branch = |name: &str, n: usize, approve: bool| {
            let mut line: Vec<store::Oid> = Vec::new();
            for i in 0..n {
                let c = commit(&format!("{name} {i}"), line.last().copied());
                store::set_ref(repo, name, c).unwrap();
                vote(repo, &alice, &store::oid_hex(&c), approve).unwrap();
                line.push(c);
            }
            line
        };
        let served = |c: &store::Oid| mirror::approved(repo).unwrap().contains(c);

        // Five more approved commits on the deploy branch than are kept,
        // and others to fill the list exactly.
        let main = branch(&store::head_target(repo).unwrap(), COUNTED_APPROVED + 5, true);
        let side = branch("refs/heads/side", COUNTED_OTHER - 5, false);
        assert_eq!(counted(repo).len(), COUNTED_APPROVED + COUNTED_OTHER);
        assert!(main.iter().all(served), "nothing has left yet");

        // Full: a ballot on a new commit waits for the git side.
        let more = commit("side more", side.last().copied());
        store::set_ref(repo, "refs/heads/side", more).unwrap();
        git.inject("standings", Inject::Lost);
        let e = vote(repo, &alice, &store::oid_hex(&more), false).unwrap_err();
        assert!(e.contains("not cast"), "{e}");
        assert!(votes(repo, &store::oid_hex(&more)).is_empty());
        assert_eq!(counted(repo).len(), COUNTED_APPROVED + COUNTED_OTHER);
        // And one that is no commit of the repo is refused as before.
        let stray = commit("stray", None);
        let e = vote(repo, &alice, &store::oid_hex(&stray), true).unwrap_err();
        assert!(e.contains("no such commit"), "{e}");

        // Answered: the five approved commits furthest from the tip leave.
        vote(repo, &alice, &store::oid_hex(&more), false).unwrap();
        assert_eq!(counted(repo).len(), COUNTED_APPROVED + COUNTED_OTHER - 4);
        assert!(!main[..5].iter().any(served));
        assert!(main[5..].iter().all(served));
        // Their ballots are on record, and one's next ballot counts it
        // again while there is room.
        assert_eq!(votes(repo, &store::oid_hex(&main[0])).len(), 1);
        vote(repo, &alice, &store::oid_hex(&main[0]), true).unwrap();
        assert!(served(&main[0]));

        // The side branch is deleted. The list fills, and the next ballot
        // drops what no ref reaches, and the approved commit past the end.
        store::delete_ref(repo, "refs/heads/side");
        let two = branch("refs/heads/two", 4, false);
        assert_eq!(counted(repo).len(), COUNTED_APPROVED + two.len());
        assert!(!served(&main[0]));
        assert!(main[5..].iter().all(served));
        let keys: Vec<String> = counted(repo).into_iter().map(|c| c.key).collect();
        assert!(two.iter().all(|c| keys.contains(&subject(c).key())));
        assert!(!side.iter().any(|c| keys.contains(&subject(c).key())));

        // Two ballots on new commits with room for one: the second to
        // land finds the list full once the git side has answered its
        // plain question, and asks for the standings before it is cast.
        let room = COUNTED_APPROVED + COUNTED_OTHER - counted(repo).len();
        let three = branch("refs/heads/three", room - 1, false);
        let (first, second) = (commit("race first", three.last().copied()), commit("race second", three.last().copied()));
        store::set_ref(repo, "refs/heads/race-first", first).unwrap();
        store::set_ref(repo, "refs/heads/race-second", second).unwrap();
        let asked = git.count("standings");
        git.meanwhile("has_commit", move || {
            // Polled once, not run: this is inside the other ballot's
            // executor, and every answer here is ready.
            use futures::FutureExt;
            super::vote(repo, &p(43), &store::oid_hex(&first), false).now_or_never().expect("ready").unwrap();
        });
        vote(repo, &alice, &store::oid_hex(&second), false).unwrap();
        assert_eq!(git.count("standings"), asked + 1, "the second asked once the first had the room");
        assert_eq!(votes(repo, &store::oid_hex(&first)).len(), 1);
        assert_eq!(votes(repo, &store::oid_hex(&second)).len(), 1);
        assert!(counted(repo).len() <= COUNTED_APPROVED + COUNTED_OTHER);

        // A repo from before the list: every commit with a ballot, cut to
        // what fits, and written by its next ballot.
        crate::kv::remove(&counted_key(repo));
        assert_eq!(counted(repo).len(), COUNTED_APPROVED + COUNTED_OTHER);
        vote(repo, &alice, &store::oid_hex(&two[0]), false).unwrap();
        let written: Vec<Counted> = crate::kv::get_json(&counted_key(repo)).expect("the ballot wrote the list");
        assert!(written.len() <= COUNTED_APPROVED + COUNTED_OTHER);
        assert!(written.iter().any(|c| c.key == subject(&two[0]).key()));
        assert!(served(main.last().unwrap()));
        crate::to_git::set_test_side(None);
    }

    /// A ballot counts only once the git side has said it holds the commit:
    /// one it does not answer for is not cast, and the voter asks again.
    /// A repo's history is replaced by its owner and no one else, an
    /// operator for a repo with no owner, and not while commits of it
    /// are voted on.
    #[test]
    fn a_history_is_replaced_by_the_owner_of_a_repo_that_takes_no_votes() {
        let reset = |repo: &str, who: &Principal, operator: bool, commit: &Oid| run(reset_history(repo, who, operator, &store::oid_hex(commit)));
        let (alice, bob) = (p(61), p(62));
        credit(&alice, 10_000_000_000);
        create_repo("t-reset", &alice, false).unwrap();
        let root = store::commit_file_for_tests("t-reset", "LICENSE", b"new terms", None);
        store::set_ref("t-reset", "refs/heads/fresh", root).unwrap();
        let a = store::commit_file_for_tests("t-reset", "f", b"reset a", None);
        let b = store::commit_file_for_tests("t-reset", "f", b"reset b", Some(a));
        let branch = store::head_target("t-reset").unwrap();

        let e = reset("t-reset", &bob, false, &root).unwrap_err();
        assert!(e.contains("does not own repo t-reset"), "{e}");
        let e = reset("t-reset", &bob, true, &root).unwrap_err();
        assert!(e.contains("no operator's"), "an operator is not the owner here: {e}");
        set_required_votes("t-reset", &alice, false, 1).unwrap();
        let e = reset("t-reset", &alice, false, &root).unwrap_err();
        assert!(e.contains("requires votes"), "{e}");
        set_required_votes("t-reset", &alice, false, 0).unwrap();
        assert!(reset("t-reset", &alice, false, &b).is_ok(), "the tip it has: nothing to do");
        assert_eq!(store::get_ref("t-reset", &branch), Some(b));

        assert_eq!(reset("t-reset", &alice, false, &root), Ok(2));
        assert_eq!(store::get_ref("t-reset", &branch), Some(root));
        assert!(store::get_object(&a).is_none() && store::get_object(&b).is_none());
        assert_eq!(reset("t-reset", &alice, false, &root), Ok(0), "asked again, it is made already");

        // A repo with no owner is an operator's, and no one else's.
        create_repo("t-reset-own", &alice, false).unwrap();
        let mut m = meta("t-reset-own").unwrap();
        m.owner = None;
        save_meta("t-reset-own", &m);
        let root = store::commit_file_for_tests("t-reset-own", "LICENSE", b"new terms of its own", None);
        store::set_ref("t-reset-own", "refs/heads/fresh", root).unwrap();
        let old = store::commit_file_for_tests("t-reset-own", "f", b"reset own", None);
        let e = reset("t-reset-own", &alice, false, &root).unwrap_err();
        assert!(e.contains("has no owner"), "{e}");
        assert_eq!(reset("t-reset-own", &alice, true, &root), Ok(1));
        assert!(store::get_object(&old).is_none());
    }

    #[test]
    fn a_ballot_waits_for_the_git_side_to_confirm_the_commit() {
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let alice = p(43);
        credit(&alice, 10_000_000_000);
        create_repo("t-ballot", &alice, false).unwrap();
        set_required_votes("t-ballot", &alice, false, 1).unwrap();
        let c = store::commit_file_for_tests("t-ballot", "f", b"ballot", None);
        let hex = store::oid_hex(&c);

        git.inject("has_commit", Inject::Lost);
        let e = vote("t-ballot", &alice, &hex, true).unwrap_err();
        assert!(e.contains("not cast"), "{e}");
        assert!(votes("t-ballot", &hex).is_empty());
        assert!(!crate::mirror::approved("t-ballot").unwrap().contains(&c));

        vote("t-ballot", &alice, &hex, true).unwrap();
        assert!(crate::mirror::approved("t-ballot").unwrap().contains(&c));

        // A ballot is on a commit of the repo: not on a blob the store
        // holds, and not on another repo's commit, which it holds too.
        let blob = store::put_object(store::ObjectType::Blob, b"ballot");
        create_repo("t-ballot-other", &alice, false).unwrap();
        let theirs = store::commit_file_for_tests("t-ballot-other", "f", b"theirs", None);
        for not_ours in [blob, theirs] {
            let hex = store::oid_hex(&not_ours);
            let e = vote("t-ballot", &alice, &hex, true).unwrap_err();
            assert!(e.contains("no such commit in t-ballot"), "{e}");
            assert!(votes("t-ballot", &hex).is_empty());
            assert!(!crate::mirror::approved("t-ballot").unwrap().contains(&not_ours));
        }
        crate::to_git::set_test_side(None);
    }

    /// A mirror write the git side does not take leaves its mark, and the
    /// retry (a timer in the canister) delivers the mirror's current state;
    /// one whose answer was lost landed, and is sent again all the same,
    /// which the git side takes as the newer write it is.
    #[test]
    fn a_mirror_write_the_git_side_does_not_take_is_retried() {
        use crate::mirrors::{self, Mirror};
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let (alice, w) = (p(44), p(45));
        credit(&alice, 10_000_000_000);
        create_repo("t-retry", &alice, false).unwrap();
        assert!(mirrors::pending("t-retry").is_empty());

        git.inject("set_push_policy", Inject::NotDelivered);
        add_member("t-retry", &alice, false, w, Role::Writer).unwrap();
        assert!(crate::mirror::may_write("t-retry", &w, false).is_err(), "the git side has not taken the write");
        assert_eq!(mirrors::pending("t-retry"), vec![Mirror::PushPolicy]);
        run(mirrors::flush_all());
        assert!(crate::mirror::may_write("t-retry", &w, false).is_ok());
        assert!(mirrors::pending("t-retry").is_empty());

        git.inject("set_push_policy", Inject::Lost);
        remove_member("t-retry", &alice, false, w).unwrap();
        assert!(crate::mirror::may_write("t-retry", &w, false).is_err(), "landed");
        assert_eq!(mirrors::pending("t-retry"), vec![Mirror::PushPolicy]);
        run(mirrors::flush_all());
        assert!(mirrors::pending("t-retry").is_empty());
        assert!(crate::mirror::may_write("t-retry", &w, false).is_err());

        // The approved set likewise, from a ballot. A ballot's write asks
        // the git side to retry the served commit's deploy, saying what
        // the app runs (nothing it can vouch for here: never deployed),
        // and so does the retry of the write, until the git side has
        // taken one; a change that is no ballot does not ask.
        set_required_votes("t-retry", &alice, false, 1).unwrap();
        assert_eq!(git.retries.borrow().last(), Some(&None));
        let c = store::commit_file_for_tests("t-retry", "f", b"retry", None);
        let writes = git.retries.borrow().len();
        git.inject("set_approved", Inject::NotDelivered);
        vote("t-retry", &alice, &store::oid_hex(&c), true).unwrap();
        assert!(!crate::mirror::approved("t-retry").unwrap().contains(&c));
        assert_eq!(mirrors::pending("t-retry"), vec![Mirror::Approved]);
        run(mirrors::flush_all());
        assert!(crate::mirror::approved("t-retry").unwrap().contains(&c));
        assert!(mirrors::pending("t-retry").is_empty());
        let ask = Some(ic_git_types::git_side::Retry { running: None });
        assert_eq!(git.retries.borrow()[writes..], [ask.clone(), ask]);
        add_member("t-retry", &alice, false, w, Role::Voter).unwrap();
        assert_eq!(git.retries.borrow().last(), Some(&None));
        crate::to_git::set_test_side(None);
    }

    /// A credit writes a payer's cover again though the rounded balance
    /// did not move: the git side counts the charges it saw off the cover
    /// it holds, and a deposit that only put back what pushes spent would
    /// otherwise leave that cover spent, every push refused, though the
    /// balance is not.
    #[test]
    fn a_credit_writes_the_cover_again() {
        use crate::mirrors;
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let alice = p(51);
        let pr = pricing();
        credit(&alice, 10_000_000_000);
        create_repo("t-refill", &alice, false).unwrap();
        assert!(mirrors::covers_pending().is_empty());
        let named = PushCharge { bytes: 10, read: 0, payer: Some(alice), refused: false, job: 0 };
        charge("t-refill", named).unwrap();
        assert!(mirrors::covers_pending().is_empty(), "a charge of a little moves no cover");
        // A deposit of what the push spent leaves the rounded balance where
        // it was, and writes the cover all the same, with the charges counted
        // so far: the git side then holds none of them against it.
        let fee = pr.push_base + 10 * pr.push_per_byte;
        let rounded = Cover::rounded(balance(&alice));
        credit(&alice, fee);
        assert_eq!(Cover::rounded(balance(&alice)), rounded);
        assert_eq!(mirrors::covers_pending(), vec![alice]);
        assert!(run(mirrors::flush_cover(&alice)));
        assert!(mirrors::covers_pending().is_empty());
        assert_eq!(cover_of(&alice).charged, pushes_charged(&alice));
        // A refund is a credit too.
        debit(&alice, 1_000, "a little").unwrap();
        assert!(mirrors::covers_pending().is_empty());
        refund(&alice, 1_000);
        assert_eq!(mirrors::covers_pending(), vec![alice]);
        crate::to_git::set_test_side(None);
    }

    /// The git side hears what each payer's balance covers (audit item
    /// 5): a cover moved by a balance change, a price change, or the first
    /// upgrade with covers is marked and written, and a repo's flush
    /// writes its payer's cover ahead of its own mirrors, so a push policy
    /// naming a payer never lands ahead of what the payer covers. A charge
    /// is counted in the cover, whether or not it moved it.
    #[test]
    fn the_git_side_hears_what_a_payer_covers() {
        use crate::mirror;
        use crate::mirrors::{self, Mirror};
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let (alice, w) = (p(49), p(50));
        let pr = pricing();
        credit(&alice, 10_000_000_000);
        assert_eq!(mirrors::covers_pending(), vec![alice], "a first deposit moves the cover");
        create_repo("t-cover", &alice, false).unwrap();
        let calls = git.calls.borrow().clone();
        let at = |c: &str| calls.iter().position(|x| *x == c).unwrap();
        assert!(at("set_cover") < at("set_push_policy"), "{calls:?}");
        assert!(mirrors::covers_pending().is_empty());
        // What the git side holds is the balance rounded down.
        let most = |p: &Principal| (cover_of(p).cycles - pr.push_base) / pr.push_per_byte;
        assert_eq!(mirror::payable("t-cover", most(&alice)), Ok(()));
        assert!(mirror::payable("t-cover", most(&alice) + 1).is_err());
        assert!(cover_of(&alice).cycles <= balance(&alice) && cover_of(&alice).cycles * 8 > balance(&alice) * 7);

        // A debit of a little moves no cover, nor does a push's charge of a
        // little: the git side counts what it saw charged itself, and the
        // next cover says how much the authority had charged by then, to
        // the payer the git side named.
        debit(&alice, 1_000, "a little").unwrap();
        assert!(mirrors::covers_pending().is_empty());
        let (before, balance0) = (cover_of(&alice), balance(&alice));
        let named = |bytes: u64, read: u64| PushCharge { bytes, read, payer: Some(alice), refused: false, job: 0 };
        charge("t-cover", named(10, 0)).unwrap();
        assert!(mirrors::covers_pending().is_empty());
        let fee = pr.push_base + 10 * pr.push_per_byte;
        assert_eq!((cover_of(&alice).charged, balance(&alice)), (before.charged + fee, balance0 - fee));
        charge_push("t-cover", 10).unwrap();
        assert_eq!(cover_of(&alice).charged, before.charged + fee, "a charge naming nobody is counted to nobody");
        // A read that cost more than the bytes is charged instead of them.
        let rent0 = meta("t-cover").unwrap().storage_bytes;
        charge("t-cover", named(10, 7 * fee)).unwrap();
        assert_eq!(balance(&alice), balance0 - 2 * fee - (pr.push_base + 7 * fee));
        assert_eq!(cover_of(&alice).charged, before.charged + fee + pr.push_base + 7 * fee);
        assert_eq!(meta("t-cover").unwrap().storage_bytes, rent0 + 10, "rent counts the bytes alone");
        // A push refused once it was taken in pays its fee and counts no rent.
        let (b1, c1) = (balance(&alice), cover_of(&alice).charged);
        charge("t-cover", PushCharge { refused: true, ..named(10, 0) }).unwrap();
        assert_eq!((balance(&alice), cover_of(&alice).charged), (b1 - fee, c1 + fee));
        assert_eq!(meta("t-cover").unwrap().storage_bytes, rent0 + 10, "nothing stored, no rent");
        // One that moves the rounded balance marks it, as any debit does.
        while !mirrors::covers_pending().contains(&alice) {
            charge("t-cover", named(100_000, 0)).unwrap();
        }
        let writes = git.count("set_cover");
        run(mirrors::flush_all());
        assert_eq!(git.count("set_cover"), writes + 1);
        assert!(mirror::payable("t-cover", most(&alice) + 1).is_err());
        assert_eq!(mirror::payable("t-cover", most(&alice)), Ok(()));

        // An unanswered cover holds back none of the repo's mirrors (a git
        // canister from before covers answers none), and stays marked.
        mirrors::mark_cover(&alice);
        git.inject("set_cover", Inject::NotDelivered);
        add_member("t-cover", &alice, false, w, Role::Writer).unwrap();
        assert!(mirrors::pending("t-cover").is_empty());
        assert!(mirror::may_write("t-cover", &w, false).is_ok());
        assert_eq!(mirrors::covers_pending(), vec![alice]);
        assert!(mirrors::take_retry_armed());
        // And stops the other covers, not the repos', in the retry.
        let bob = p(51);
        credit(&bob, 10_000_000_000);
        create_repo("t-cover-b", &bob, false).unwrap();
        mirrors::mark_cover(&alice);
        mirrors::mark_cover(&bob);
        mirrors::mark(&"t-cover-b".to_string(), Mirror::DeployConfigs);
        git.inject("set_cover", Inject::NotDelivered);
        let writes = git.count("set_cover");
        run(mirrors::flush_all());
        assert!(mirrors::pending("t-cover-b").is_empty(), "the repo's write went");
        assert_eq!(git.count("set_cover"), writes + 2, "one unanswered, then the repo's payer's own");
        run(mirrors::flush_all());
        assert!(mirrors::covers_pending().is_empty());

        // Behind on rent: the payer is named delinquent.
        let mut m = meta("t-cover").unwrap();
        m.delinquent = true;
        save_meta("t-cover", &m);
        run(mirrors::flush("t-cover"));
        assert!(mirror::payable("t-cover", 1).unwrap_err().contains("behind on storage rent"));
        m.delinquent = false;
        save_meta("t-cover", &m);
        run(mirrors::flush("t-cover"));

        // An operator's repo names nobody, and every push is taken.
        crate::tenancy::set_test_controller(alice, true);
        operator_changed(&alice);
        run(mirrors::flush_all());
        assert_eq!(mirror::payable("t-cover", 1 << 30), Ok(()));
        crate::tenancy::set_test_controller(alice, false);
        operator_changed(&alice);
        run(mirrors::flush_all());
        assert!(mirror::payable("t-cover", 1 << 30).is_err());

        // A price change moves every payer's cover.
        set_pricing(Pricing { push_per_byte: pr.push_per_byte * 2, ..pr.clone() });
        mirrors::mark_all_covers();
        let both = || {
            let mut v = mirrors::covers_pending();
            v.sort();
            v
        };
        assert_eq!(both(), [alice, bob]);
        run(mirrors::flush_all());
        assert!(mirror::payable("t-cover", most(&alice) / 2 + 1).is_err());
        set_pricing(pr);
        mirrors::mark_all_covers();
        run(mirrors::flush_all());

        // The first upgrade with covers marks every payer's cover, once.
        mirrors::mark_covers_once();
        assert_eq!(both(), [alice, bob]);
        run(mirrors::flush_all());
        mirrors::mark_covers_once();
        assert!(mirrors::covers_pending().is_empty());
        // The first cover the git side answers marks every push policy,
        // once: one written before it went to a git canister from before
        // covers, which kept no payer (the authority upgraded first).
        crate::kv::remove("mirrors:covers-answered");
        git.inject("set_cover", Inject::NotDelivered);
        mirrors::mark_cover(&alice);
        run(mirrors::flush_all());
        assert!(mirrors::pending("t-cover").is_empty(), "not answered: nothing marked");
        mirrors::mark_cover(&alice);
        assert!(run(mirrors::flush_cover(&alice)));
        assert_eq!((mirrors::pending("t-cover"), mirrors::pending("t-cover-b")), (vec![Mirror::PushPolicy], vec![Mirror::PushPolicy]));
        run(mirrors::flush_all());
        mirrors::mark_cover(&alice);
        run(mirrors::flush_all());
        assert!(mirrors::pending("t-cover").is_empty(), "once");

        // The git side names a payer who does not pay (a controller added
        // or removed, which nothing here sees): the policy is marked.
        payer_named("t-cover", Some(alice));
        assert!(mirrors::pending("t-cover").is_empty(), "named as it is");
        payer_named("t-cover", None);
        assert_eq!(mirrors::pending("t-cover"), vec![Mirror::PushPolicy]);
        assert_eq!(mirrors::covers_pending(), vec![alice]);
        run(mirrors::flush_all());
        // A git side that never answered a cover names nobody: it keeps no
        // payers, and its policy is not marked for that, push after push.
        crate::kv::remove("mirrors:covers-answered");
        payer_named("t-cover", None);
        assert!(mirrors::pending("t-cover").is_empty() && mirrors::covers_pending().is_empty());
        crate::kv::set_json("mirrors:covers-answered", &true);
        crate::tenancy::set_test_controller(alice, true);
        payer_named("t-cover", Some(alice));
        assert_eq!(mirrors::pending("t-cover"), vec![Mirror::PushPolicy]);
        assert_eq!(mirrors::covers_pending(), vec![alice], "the one named counts the charge: their cover is written");
        assert!(mirrors::take_retry_armed());
        // The push is exempt now and charged nothing, but counted to the one
        // the git side named, as the git side counts it.
        let (b2, c2) = (balance(&alice), cover_of(&alice).charged);
        charge("t-cover", named(10, 0)).unwrap();
        assert_eq!((balance(&alice), cover_of(&alice).charged), (b2, c2 + fee));
        run(mirrors::flush_all());
        assert_eq!(mirror::payer_of("t-cover"), None);
        crate::tenancy::set_test_controller(alice, false);
        operator_changed(&alice);
        run(mirrors::flush_all());

        // A refused push pays what the balance holds, up to its fee; one
        // that would store is refused for want of it, as before.
        let short = fee / 2;
        debit(&alice, balance(&alice) - short, "all but a little").unwrap();
        assert!(charge("t-cover", named(10, 0)).unwrap_err().contains("insufficient"));
        assert_eq!(balance(&alice), short);
        charge("t-cover", PushCharge { refused: true, ..named(10, 0) }).unwrap();
        assert_eq!(balance(&alice), 0);
        charge("t-cover", PushCharge { refused: true, ..named(10, 0) }).unwrap();
        crate::to_git::set_test_side(None);
    }

    /// post_upgrade's `resume` writes nothing: a write is a call, which
    /// the IC refuses in post_upgrade, so one there would trap the
    /// upgrade. It arms the retry, which writes the marked mirrors once
    /// the canister is idle; with nothing marked it arms nothing.
    #[test]
    fn resume_writes_nothing_and_leaves_the_marks_to_the_retry() {
        use crate::mirrors::{self, Mirror};
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let (alice, w) = (p(47), p(48));
        credit(&alice, 10_000_000_000);
        create_repo("t-resume", &alice, false).unwrap();
        git.inject("set_push_policy", Inject::NotDelivered);
        add_member("t-resume", &alice, false, w, Role::Writer).unwrap();
        assert_eq!(mirrors::pending("t-resume"), vec![Mirror::PushPolicy]);
        mirrors::take_retry_armed();

        let calls = git.calls.borrow().len();
        mirrors::resume();
        assert_eq!(git.calls.borrow().len(), calls, "no call from post_upgrade");
        assert_eq!(mirrors::pending("t-resume"), vec![Mirror::PushPolicy], "the mark kept");
        assert!(mirrors::take_retry_armed(), "the retry armed");

        // What the retry's timer runs.
        run(mirrors::flush_all());
        assert!(mirrors::pending("t-resume").is_empty());
        assert!(crate::mirror::may_write("t-resume", &w, false).is_ok());
        mirrors::resume();
        assert!(!mirrors::take_retry_armed(), "nothing marked, nothing armed");
        crate::to_git::set_test_side(None);
    }

    /// The cut (docs/CANISTER_SPLIT.md, step 16.4): a git side holding the
    /// repos with none of their mirrors -- the git canister after the
    /// import -- serves none of the sites until `rewrite_all` has written
    /// every mirror of every repo, then serves each as it should: a gated
    /// repo its approved commit, not the tip pushed after it. A write the
    /// git side does not take stays pending until the retry delivers it.
    #[test]
    fn the_cut_rewrites_every_mirror() {
        use crate::mirrors::{self, Mirror};
        let git = Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let alice = p(46);
        credit(&alice, 10_000_000_000);
        create_repo("t-cut-open", &alice, false).unwrap();
        create_repo("t-cut-gated", &alice, false).unwrap();
        set_required_votes("t-cut-gated", &alice, false, 1).unwrap();
        let open = store::commit_file_for_tests("t-cut-open", "index.html", b"open", None);
        let approved = store::commit_file_for_tests("t-cut-gated", "index.html", b"approved", None);
        vote("t-cut-gated", &alice, &store::oid_hex(&approved), true).unwrap();
        let tip = store::commit_file_for_tests("t-cut-gated", "index.html", b"unapproved", Some(approved));
        for repo in ["t-cut-open", "t-cut-gated"] {
            crate::kv::remove(&format!("served:{repo}"));
            for m in ["push", "approved", "deploy", "seq"] {
                crate::kv::remove(&format!("mirror:{m}:{repo}"));
            }
            assert_eq!(ic_git_git::site::served_commit(repo), Err(ic_git_git::site::AWAITING_AUTHORITY));
        }

        // The marks alone, with no write: what set_git_canister does
        // before its first await, so get_mirrors_pending is true from
        // the naming on, and an upgrade in the top-up's window leaves the
        // marks for post_upgrade's retry.
        let before = git.calls.borrow().len();
        mirrors::mark_all();
        assert_eq!(git.calls.borrow().len(), before, "marking writes nothing");
        for repo in ["t-cut-open", "t-cut-gated"] {
            assert!(mirrors::repos_pending().contains(&repo.to_string()), "{repo} pending from the marks on");
            assert_eq!(mirrors::pending(repo), mirrors::ALL.to_vec());
        }

        git.inject("set_deploy_configs", Inject::NotDelivered);
        let before = git.calls.borrow().len();
        run(mirrors::rewrite_all());
        // Each repo's deploy configs go before its approved set: the git
        // side follows the set it takes with the configs it holds then.
        let calls = git.calls.borrow()[before..].to_vec();
        assert!(calls.contains(&"set_approved"));
        for (i, c) in calls.iter().enumerate() {
            if *c == "set_approved" {
                assert_eq!(calls[i - 1], "set_deploy_configs", "{calls:?}");
            }
        }
        // The first repo by name, the gated one, did not take its deploy
        // configs, and its approved set waits behind them: written alone,
        // the git side would follow it with no configs and submit no job.
        assert_eq!(ic_git_git::site::served_commit("t-cut-open"), Ok(open));
        assert!(crate::mirror::may_write("t-cut-gated", &alice, false).is_ok());
        let pending: Vec<_> = mirrors::repos_pending().into_iter().filter(|r| r.starts_with("t-cut-")).collect();
        assert_eq!(pending, ["t-cut-gated"], "the repo whose write the git side did not take");
        assert_eq!(mirrors::pending("t-cut-gated"), vec![Mirror::DeployConfigs, Mirror::Approved]);
        assert_eq!(ic_git_git::site::served_commit("t-cut-gated"), Err(ic_git_git::site::AWAITING_AUTHORITY));
        let before = git.calls.borrow().len();
        run(mirrors::flush_all());
        assert_eq!(git.calls.borrow()[before..], ["set_deploy_configs", "set_approved"], "the retry, in order");
        assert_eq!(ic_git_git::site::served_commit("t-cut-gated"), Ok(approved), "not the tip {tip:?}");
        assert!(mirrors::repos_pending().iter().all(|r| !r.starts_with("t-cut-")));
        crate::to_git::set_test_side(None);
    }
}
