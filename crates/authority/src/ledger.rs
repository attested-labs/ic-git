//! Cycles-ledger deposits (docs/TENANCY.md).
//!
//! A tenant funds their account by approving this canister on the cycles
//! ledger (`icrc2_approve`) and calling `deposit_from_cycles_ledger`. Two
//! calls follow: `icrc2_transfer_from` moves the cycles to this canister's
//! ledger account, then `withdraw` turns that ledger balance into real
//! canister cycles. The account is credited with the amount net of the
//! ledger's withdraw fee.
//!
//! The transfer is the step that takes the tenant's cycles, so it is kept
//! in a journal (`ic_custody::journal`) until it is settled: recorded in
//! `pending_cycles_deposits` before anything moves, under an id that is
//! also its `created_at_time`, so a deposit whose reply was lost is
//! settled by making it again (`finish_cycles_deposit`), which the ledger
//! takes only once. Past the ledger's dedup window it goes to
//! `failed_cycles_deposits` for the operators (`cycles_resolve_failed`).
//!
//! Failure between the two calls leaves cycles sitting in this canister's
//! ledger account. The tenant is credited anyway -- the cycles are ours, just
//! in the wrong place -- and the event is logged for the operator to sweep
//! (`stranded_deposits`). It is logged before the `withdraw` goes out and
//! taken off when it answers, so a reply that is never handled leaves it
//! listed. The ledger's interface is ic_custody's (`icrc`, `cycles_ledger`).

use crate::tenancy;
use candid::{CandidType, Nat, Principal};
use ic_custody::cycles_ledger::{WithdrawArgs, WithdrawError};
use ic_custody::icrc::{Account, TransferFromArgs};
use ic_custody::journal::{Attempt, Claim, Entry, Id, Journal, Keys, Resolution};
use ic_custody::outcome::{classify_transfer_from, Moved};
use ic_dev_kit_rs::intercanister;
use serde::{Deserialize, Serialize};

/// Mainnet cycles ledger. Overridable through META for local testing.
pub use ic_custody::cycles_ledger::CYCLES_LEDGER;
/// The ledger's transfer/withdraw fee.
pub const LEDGER_FEE: u64 = 100_000_000;
const LEDGER_KEY: &str = "tenancy:cycles_ledger";
const STRANDED_KEY: &str = "tenancy:stranded";
const PENDING_KEY: &str = "tenancy:cycles_pending";
const FAILED_KEY: &str = "tenancy:cycles_failed";
const SETTLED_KEY: &str = "tenancy:cycles_settled";
const LAST_ID_KEY: &str = "tenancy:cycles_last_id";
/// How many settled deposits are remembered, to answer a late finish.
const SETTLED_KEEP: usize = 200;
/// What a stranded deposit reads while its `withdraw` has not answered.
const NOT_CONFIRMED: &str = "withdraw: no reply handled yet";

pub fn ledger_id() -> Principal {
    crate::kv::get_json::<String>(LEDGER_KEY)
        .and_then(|t| Principal::from_text(t).ok())
        .unwrap_or_else(|| Principal::from_text(CYCLES_LEDGER).unwrap())
}

pub fn set_ledger_id(p: Principal) {
    crate::kv::set_json(LEDGER_KEY, &p.to_text());
}

/// A deposit whose cycles reached this canister's ledger account but could
/// not be withdrawn into the canister. The tenant was credited regardless.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct Stranded {
    pub who: Principal,
    pub amount: u64,
    pub error: String,
    pub at_ns: u64,
}

pub fn stranded() -> Vec<Stranded> {
    crate::kv::get_json(STRANDED_KEY).unwrap_or_default()
}

fn record_stranded(s: Stranded) {
    let mut all = stranded();
    all.push(s);
    crate::kv::set_json(STRANDED_KEY, &all);
}

/// Log `net` cycles of deposit `id` as stranded, before their `withdraw`
/// goes out: a reply that is never handled leaves them listed.
fn mark_stranded(who: Principal, net: u64, id: u64) {
    record_stranded(Stranded { who, amount: net, error: NOT_CONFIRMED.into(), at_ns: id });
}

/// The `withdraw` of deposit `id` answered: off the list if it delivered
/// the cycles, and with its error if it did not.
fn note_withdraw(who: Principal, id: u64, error: Option<String>) {
    let mut all = stranded();
    let Some(i) = all.iter().position(|s| s.who == who && s.at_ns == id && s.error == NOT_CONFIRMED) else {
        return;
    };
    match error {
        None => {
            all.remove(i);
        }
        Some(e) => {
            all[i].error = e;
            all[i].at_ns = crate::clock::now_ns();
        }
    }
    crate::kv::set_json(STRANDED_KEY, &all);
}

// --- deposits in flight ---------------------------------------------------------------

/// A deposit whose transfer has not been settled yet.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PendingCyclesDeposit {
    /// Also the transfer's `created_at_time`, which makes a replay of it
    /// idempotent on the ledger.
    pub id: u64,
    pub who: Principal,
    /// What the transfer moves. The account gains it less one ledger fee,
    /// the `withdraw`'s.
    pub amount: u64,
    /// The ledger it is on: every replay uses this one, not the ledger in
    /// force, since a replay must repeat the first transfer exactly.
    pub ledger: Principal,
    pub at_ns: u64,
    pub last_error: Option<String>,
    /// An attempt's outcome was unknown, so the transfer may have
    /// happened: from then on a refusal is no proof that nothing moved.
    #[serde(default)]
    pub uncertain: bool,
    /// An attempt has sent the ledger call and not yet handled its reply.
    #[serde(default)]
    pub in_flight: bool,
}

/// A deposit no replay can settle, kept for the operators.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FailedCyclesDeposit {
    pub id: u64,
    pub who: Principal,
    pub amount: u64,
    pub ledger: Principal,
    pub error: String,
    pub at_ns: u64,
}

/// A settled deposit, remembered to answer a late finish.
#[derive(Serialize, Deserialize, Clone)]
pub struct Settled {
    id: u64,
    who: Principal,
}

impl Id for PendingCyclesDeposit {
    fn id(&self) -> u64 {
        self.id
    }
}

impl Id for FailedCyclesDeposit {
    fn id(&self) -> u64 {
        self.id
    }
}

impl Id for Settled {
    fn id(&self) -> u64 {
        self.id
    }
}

impl Entry for PendingCyclesDeposit {
    type Settled = Settled;
    type Failed = FailedCyclesDeposit;

    fn attempt(&mut self) -> Attempt<'_> {
        Attempt { last_error: &mut self.last_error, uncertain: &mut self.uncertain, in_flight: &mut self.in_flight }
    }

    fn settled(&self) -> Settled {
        Settled { id: self.id, who: self.who }
    }

    fn failed(&self, error: &str, at_ns: u64) -> FailedCyclesDeposit {
        FailedCyclesDeposit { id: self.id, who: self.who, amount: self.amount, ledger: self.ledger, error: error.to_string(), at_ns }
    }
}

const JOURNAL: Journal<PendingCyclesDeposit> = Journal::new(
    &crate::Meta,
    Keys { pending: PENDING_KEY, failed: FAILED_KEY, settled: SETTLED_KEY, last_id: LAST_ID_KEY },
    SETTLED_KEEP,
);

/// The deposits not yet settled. A stored list that does not decode is an
/// error that names its key, never an empty list (the journal's rule, as
/// for every read of it below).
pub fn pending() -> Result<Vec<PendingCyclesDeposit>, String> {
    JOURNAL.pending()
}

pub fn failed() -> Result<Vec<FailedCyclesDeposit>, String> {
    JOURNAL.failed()
}

/// Is deposit `id` one `who` made, pending or settled? What
/// `finish_cycles_deposit` asks of a caller who is no operator. No one
/// made a deposit in a list that cannot be read.
pub fn is_depositor(id: u64, who: &Principal) -> bool {
    JOURNAL.get(id).is_ok_and(|p| p.is_some_and(|p| p.who == *who)) || JOURNAL.settled(id).is_ok_and(|s| s.is_some_and(|s| s.who == *who))
}

/// What settling a deposit's transfer came to.
#[derive(Debug, PartialEq)]
enum Booked {
    /// It happened, now: `who` is credited `net`, which sits in this
    /// canister's ledger account, logged as stranded until its `withdraw`
    /// (under `ledger`, for deposit `id`) delivers it.
    Now { who: Principal, net: u64, ledger: Principal, id: u64 },
    /// An earlier call settled it: the depositor's balance.
    Before(u64),
}

/// Credit a transfer that happened, less the fee its `withdraw` costs, and
/// log the cycles as stranded until that `withdraw` answers. One step with
/// taking the deposit off the journal: no await comes between.
fn book(who: Principal, amount: u64, ledger: Principal, id: u64) -> Booked {
    let net = amount - LEDGER_FEE;
    tenancy::credit(&who, net);
    mark_stranded(who, net, id);
    Booked::Now { who, net, ledger, id }
}

/// Settle deposit `id` on its transfer's outcome.
fn settle(id: u64, moved: Moved) -> Result<Booked, String> {
    match JOURNAL.resolve(id, moved)? {
        Resolution::Happened(p) => Ok(book(p.who, p.amount, p.ledger, p.id)),
        Resolution::AlreadySettled(s) => Ok(Booked::Before(tenancy::balance(&s.who))),
        Resolution::Missing => Err(format!("no pending cycles deposit {id}")),
        Resolution::RefusedUncertain(e) => Err(format!(
            "{e}; an earlier attempt's outcome is unknown, so this refusal does not show that \
             nothing moved. It stays pending: finish_cycles_deposit({id}) again, and past the \
             ledger's dedup window it goes to the operators"
        )),
        Resolution::Refused(_, e) => Err(e),
        Resolution::Unknown(e) => Err(format!("{e}; the deposit's outcome is unknown, finish_cycles_deposit({id}) replays it safely")),
        Resolution::Failed(e) => Err(format!("{e}; recorded in failed_cycles_deposits for the operators")),
    }
}

/// Settle failed deposit `id` (operators), once its ledger shows whether
/// it happened: a transfer from its principal to this canister whose
/// `created_at_time` is `id`. One that happened is credited, less the
/// `withdraw`'s fee; one that did not only leaves the list. Either way it
/// is settled from then on, so `finish_cycles_deposit(id)` reports the
/// balance. The settled ids are read before the deposit leaves the failed
/// list: if they cannot be read it stays there.
fn resolve_failed_entry(id: u64, happened: bool) -> Result<Booked, String> {
    JOURNAL.settled(id)?;
    let f = JOURNAL.take_failed(id)?.ok_or_else(|| format!("no failed cycles deposit {id}"))?;
    JOURNAL.record_settled(Settled { id: f.id, who: f.who })?;
    Ok(if happened { book(f.who, f.amount, f.ledger, f.id) } else { Booked::Before(tenancy::balance(&f.who)) })
}

// --- the calls --------------------------------------------------------------------------

async fn pull(p: &PendingCyclesDeposit) -> Moved {
    let reply = intercanister::call(
        p.ledger,
        "icrc2_transfer_from",
        (TransferFromArgs {
            spender_subaccount: None,
            from: Account::of(p.who),
            to: Account::of(ic_cdk::api::canister_self()),
            amount: Nat::from(p.amount),
            fee: None,
            memo: None,
            // Identical on every replay: what makes a replay idempotent.
            created_at_time: Some(p.id),
        },),
    )
    .await;
    classify_transfer_from(reply, "cycles ledger")
}

/// Turn what a booked deposit left in this canister's ledger account into
/// its own cycles; returns the depositor's balance. A `withdraw` that
/// fails changes no balance: the cycles stay listed as stranded.
async fn deliver(booked: Booked) -> u64 {
    let (who, net, ledger, id) = match booked {
        Booked::Now { who, net, ledger, id } => (who, net, ledger, id),
        Booked::Before(balance) => return balance,
    };
    let pulled: Result<Result<Nat, WithdrawError>, String> = intercanister::call(
        ledger,
        "withdraw",
        (WithdrawArgs {
            amount: Nat::from(net),
            from_subaccount: None,
            to: ic_cdk::api::canister_self(),
            created_at_time: None,
        },),
    )
    .await;
    note_withdraw(
        who,
        id,
        match pulled {
            Ok(Ok(_)) => None,
            Ok(Err(e)) => Some(format!("withdraw: {e:?}")),
            Err(e) => Some(format!("withdraw call: {e}")),
        },
    );
    tenancy::balance(&who)
}

/// Claim deposit `id` for one attempt (`ic_custody::journal`).
fn claim(id: u64) -> Result<Claim, String> {
    JOURNAL
        .claim(id)
        .ok_or_else(|| format!("cycles deposit {id} is being finished by an earlier call; ask again when it has answered (finish_cycles_deposit({id}))"))
}

async fn advance(id: u64) -> Result<u64, String> {
    let _claim = claim(id)?;
    let p = JOURNAL.begin_attempt(id)?.ok_or_else(|| format!("no pending cycles deposit {id}"))?;
    let moved = pull(&p).await;
    Ok(deliver(settle(id, moved)?).await)
}

/// What a deposit must pass before anything is recorded.
fn check(who: &Principal, amount: u64) -> Result<(), String> {
    if *who == Principal::anonymous() {
        return Err("sign in first: the anonymous principal cannot hold a balance".into());
    }
    if amount <= 2 * LEDGER_FEE {
        return Err(format!("deposit at least {} cycles (two ledger fees)", 2 * LEDGER_FEE + 1));
    }
    Ok(())
}

/// Record a deposit before anything moves; returns its id.
fn record(who: Principal, amount: u64) -> Result<u64, String> {
    let id = JOURNAL.next_id()?;
    JOURNAL.add(PendingCyclesDeposit {
        id,
        who,
        amount,
        ledger: ledger_id(),
        at_ns: crate::clock::now_ns(),
        last_error: None,
        uncertain: false,
        in_flight: false,
    })?;
    Ok(id)
}

/// Pull `amount` cycles the caller approved on the cycles ledger into their
/// account here. Returns the new balance.
pub async fn deposit_from_cycles_ledger(who: Principal, amount: u64) -> Result<u64, String> {
    check(&who, amount)?;
    advance(record(who, amount)?).await
}

/// Replay pending deposit `id` whose outcome was unknown. For the
/// depositor or an operator. Returns the depositor's balance.
pub async fn finish(caller: Principal, operator: bool, id: u64) -> Result<u64, String> {
    match JOURNAL.get(id)? {
        Some(p) if p.who == caller || operator => advance(id).await,
        Some(_) => Err("only the depositor, or an operator, may finish this cycles deposit".into()),
        None => match JOURNAL.settled(id)? {
            Some(s) if s.who == caller || operator => Ok(tenancy::balance(&s.who)),
            _ => Err(format!("no pending cycles deposit {id}")),
        },
    }
}

/// Settle failed deposit `id` by what its ledger shows (operators), and
/// withdraw what one that happened left in this canister's ledger account.
/// Returns the depositor's balance.
pub async fn resolve_failed(id: u64, happened: bool) -> Result<u64, String> {
    Ok(deliver(resolve_failed_entry(id, happened)?).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(n: u8) -> Principal {
        Principal::from_slice(&[n; 8])
    }

    const AMOUNT: u64 = 10 * LEDGER_FEE;
    const NET: u64 = 9 * LEDGER_FEE;

    fn block() -> Moved {
        Moved::Block(Nat::from(1u64))
    }

    fn pend(who: Principal) -> u64 {
        record(who, AMOUNT).unwrap()
    }

    fn stranded_of(who: Principal) -> Vec<Stranded> {
        stranded().into_iter().filter(|s| s.who == who).collect()
    }

    #[test]
    fn a_small_or_anonymous_deposit_records_nothing() {
        assert!(check(&Principal::anonymous(), AMOUNT).is_err());
        assert!(check(&p(20), 2 * LEDGER_FEE).is_err());
        assert!(check(&p(20), 2 * LEDGER_FEE + 1).is_ok());
    }

    #[test]
    fn a_deposit_is_recorded_under_its_own_id_before_anything_moves() {
        let who = p(21);
        let (a, b) = (pend(who), pend(who));
        assert!(b > a, "two deposits never share a created_at_time");
        let mine: Vec<_> = pending().unwrap().into_iter().filter(|d| d.who == who).collect();
        assert_eq!(mine.len(), 2);
        assert_eq!(mine[0].ledger, ledger_id());
        assert_eq!(tenancy::balance(&who), 0);
        assert!(is_depositor(a, &who) && !is_depositor(a, &p(22)));
    }

    #[test]
    fn a_transfer_that_happened_credits_once_and_is_stranded_until_withdrawn() {
        let who = p(23);
        let id = pend(who);
        let booked = settle(id, block()).unwrap();
        assert_eq!(booked, Booked::Now { who, net: NET, ledger: ledger_id(), id });
        assert_eq!(tenancy::balance(&who), NET);
        assert_eq!(stranded_of(who).len(), 1, "listed before the withdraw goes out");
        assert_eq!(stranded_of(who)[0].error, NOT_CONFIRMED);
        // A second settlement (a late finish) credits nothing.
        assert_eq!(settle(id, block()).unwrap(), Booked::Before(NET));
        assert_eq!(tenancy::balance(&who), NET);
        assert_eq!(stranded_of(who).len(), 1);
        // The withdraw delivered: nothing is stranded.
        note_withdraw(who, id, None);
        assert!(stranded_of(who).is_empty());
        assert!(is_depositor(id, &who), "remembered once settled");
        assert_eq!(futures::executor::block_on(finish(who, false, id)), Ok(NET));
        assert!(futures::executor::block_on(finish(p(24), false, id)).is_err());
    }

    #[test]
    fn a_withdraw_that_fails_leaves_the_credit_and_says_why() {
        let who = p(25);
        let id = pend(who);
        settle(id, block()).unwrap();
        note_withdraw(who, id, Some("withdraw: TemporarilyUnavailable".into()));
        assert_eq!(tenancy::balance(&who), NET);
        assert_eq!(stranded_of(who)[0].error, "withdraw: TemporarilyUnavailable");
        assert_eq!(stranded_of(who)[0].amount, NET);
    }

    #[test]
    fn a_refusal_drops_the_deposit_and_credits_nothing() {
        let who = p(26);
        let id = pend(who);
        let e = settle(id, Moved::Refused("cycles ledger transfer_from: InsufficientAllowance".into())).unwrap_err();
        assert!(e.contains("InsufficientAllowance"), "{e}");
        assert_eq!(tenancy::balance(&who), 0);
        assert!(JOURNAL.get(id).unwrap().is_none());
        assert!(!is_depositor(id, &who));
    }

    /// The reply is lost: the deposit stays pending, and the replay, which
    /// the ledger answers with the first transfer's block, credits it once.
    #[test]
    fn a_lost_reply_is_settled_by_its_replay() {
        let who = p(27);
        let id = pend(who);
        JOURNAL.begin_attempt(id).unwrap().unwrap();
        let e = settle(id, Moved::Unknown("cycles ledger transfer_from call: timeout".into())).unwrap_err();
        assert!(e.contains(&format!("finish_cycles_deposit({id})")), "{e}");
        let kept = JOURNAL.get(id).unwrap().unwrap();
        assert!(kept.uncertain && !kept.in_flight);
        assert_eq!(tenancy::balance(&who), 0);
        // From here a refusal is no proof that nothing moved.
        let e = settle(id, Moved::Refused("cycles ledger transfer_from: TemporarilyUnavailable".into())).unwrap_err();
        assert!(e.contains("stays pending"), "{e}");
        assert!(JOURNAL.get(id).unwrap().is_some());
        // The replay: Duplicate { duplicate_of } classifies as its block.
        assert!(matches!(settle(id, block()).unwrap(), Booked::Now { net: NET, .. }));
        assert_eq!(tenancy::balance(&who), NET);
        assert!(JOURNAL.get(id).unwrap().is_none());
    }

    /// An upgrade drops the reply of a call that is out: the next attempt
    /// finds the mark and treats the deposit as uncertain.
    #[test]
    fn an_attempt_whose_reply_was_never_handled_makes_it_uncertain() {
        let who = p(28);
        let id = pend(who);
        assert!(!JOURNAL.begin_attempt(id).unwrap().unwrap().uncertain);
        assert!(JOURNAL.begin_attempt(id).unwrap().unwrap().uncertain);
        let e = settle(id, Moved::Refused("cycles ledger transfer_from: InsufficientFunds".into())).unwrap_err();
        assert!(e.contains("stays pending"), "{e}");
        assert_eq!(tenancy::balance(&who), 0);
    }

    #[test]
    fn past_the_dedup_window_it_goes_to_the_operators() {
        let (who, other) = (p(29), p(30));
        let (a, b) = (pend(who), pend(other));
        for id in [a, b] {
            let e = settle(id, Moved::Lost("the transfer_from is too old to replay on the cycles ledger".into())).unwrap_err();
            assert!(e.contains("failed_cycles_deposits"), "{e}");
        }
        assert!(failed().unwrap().iter().any(|f| f.id == a && f.who == who && f.amount == AMOUNT));
        // The ledger shows the first happened and the second did not.
        assert!(matches!(resolve_failed_entry(a, true).unwrap(), Booked::Now { net: NET, .. }));
        assert_eq!(resolve_failed_entry(b, false).unwrap(), Booked::Before(0));
        assert_eq!((tenancy::balance(&who), tenancy::balance(&other)), (NET, 0));
        assert!(resolve_failed_entry(a, true).is_err(), "resolved once");
        assert!(!failed().unwrap().iter().any(|f| f.id == a || f.id == b));
        assert!(is_depositor(a, &who) && is_depositor(b, &other));
    }

    /// A second attempt is refused while the first holds the deposit, and
    /// its refusal does not release the first's claim (#229).
    #[test]
    fn one_attempt_at_a_time() {
        let id = pend(p(31));
        let first = claim(id).unwrap();
        assert!(claim(id).unwrap_err().contains("being finished"));
        assert!(claim(id).is_err(), "the refused claim released nothing");
        drop(first);
        assert!(claim(id).is_ok());
    }

    /// A list of deposits that does not decode is a refusal wherever it is
    /// read (until 2026-12 an empty list, which the next deposit recorded
    /// was written over it as): nothing is credited on it, and a deposit
    /// leaves one list only once the list it goes to has been read.
    #[test]
    fn deposits_that_do_not_decode_are_a_refusal_and_never_written_over() {
        let who = p(40);
        let id = pend(who);
        crate::kv::set_bytes(SETTLED_KEY, b"{".to_vec());
        let e = settle(id, block()).unwrap_err();
        assert!(e.contains(SETTLED_KEY) && e.contains("does not decode"), "{e}");
        assert_eq!(tenancy::balance(&who), 0, "nothing credited");
        assert!(pending().unwrap().iter().any(|d| d.id == id), "still pending");
        crate::kv::remove(SETTLED_KEY);
        settle(id, Moved::Lost("too old".into())).unwrap_err();
        crate::kv::set_bytes(SETTLED_KEY, b"{".to_vec());
        assert!(resolve_failed_entry(id, true).is_err());
        assert!(failed().unwrap().iter().any(|f| f.id == id), "still on the failed list");
        assert_eq!(tenancy::balance(&who), 0);
        crate::kv::remove(SETTLED_KEY);
        let good = crate::kv::get_bytes(PENDING_KEY).unwrap();
        crate::kv::set_bytes(PENDING_KEY, b"oops".to_vec());
        assert!(pending().unwrap_err().contains(PENDING_KEY));
        assert!(record(who, AMOUNT).is_err() && settle(id, block()).is_err());
        assert!(futures::executor::block_on(finish(who, true, id)).is_err());
        assert!(!is_depositor(id, &who));
        assert_eq!(crate::kv::get_bytes(PENDING_KEY), Some(b"oops".to_vec()));
        crate::kv::set_bytes(PENDING_KEY, good);
        assert!(matches!(resolve_failed_entry(id, true).unwrap(), Booked::Now { net: NET, .. }));
    }
}
