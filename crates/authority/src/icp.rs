//! ICP deposits (docs/TENANCY.md, "Money"): fund an ic-git balance from ICP,
//! the route OISY users actually hold.
//!
//! The tenant approves this canister on the ICP ledger (`icrc2_approve`, for
//! the amount plus one ledger fee) and calls `deposit_from_icp`. Then:
//!
//! 1. `icrc2_transfer_from` moves the ICP from the tenant straight to the
//!    cycles minting canister (CMC), into the account the CMC reads as "top
//!    up this canister": owner CMC, subaccount derived from this canister's
//!    principal, memo `TPUP`.
//! 2. `notify_top_up` asks the CMC to turn that block into cycles, which it
//!    deposits into this canister and reports back.
//! 3. The tenant is credited with exactly the cycles the CMC reported.
//!
//! Every deposit is recorded as pending before anything moves, under an id
//! that is also the transfer's `created_at_time`, and stays pending until
//! its cycles are credited or it is settled otherwise:
//!
//! - The ICP ledger deduplicates a transfer with the same arguments and
//!   `created_at_time` for 24 hours, answering `Duplicate { duplicate_of }`.
//!   So a transfer whose outcome is unknown (its reply lost or undecodable)
//!   is replayed safely: if it happened, the replay returns its block; if
//!   not, the replay makes it. Only a definite refusal (insufficient
//!   allowance, and the like: nothing moved) drops the entry, and only
//!   while no attempt's outcome has been unknown: after one, the first
//!   transfer may have reached the CMC, and a refused replay (the ledger
//!   unavailable, say) does not show it did not, so the entry stays
//!   pending until a replay finds its block, or, past the dedup window,
//!   the operator settles it. An attempt cut off between its transfer and
//!   the reply (an upgrade drops the reply, since the governor does not
//!   stop the canister to install) leaves a stable `in_flight` mark, and
//!   the next attempt counts that as an unknown outcome, as a finish
//!   counts any deposit still waiting for its block (a refusal would have
//!   dropped it), which covers one stored before the marks. Until 2026-12
//!   any refusal dropped the entry, and ICP that had reached the CMC could
//!   be left with no entry to credit; gas.rs had this rule already, and
//!   both now keep their transfers in the same journal
//!   (`ic_custody::journal`).
//! - Once the block is known the ICP is the CMC's. A failed notify stays
//!   pending; `Processing` and transient errors are retried by
//!   `finish_icp_deposit(id)`. A refund drops the entry (the CMC returns the
//!   ICP, less a fee, to the tenant). Errors that no retry can fix --
//!   `TransactionTooOld`, `InvalidTransaction`, a replay past the ledger's
//!   dedup window -- move it to `failed_icp_deposits` for the operator.
//! - Each deposit keeps the ledger and CMC it started with, and every
//!   retry uses those: `set_icp_ledgers` redirects only new deposits.
//! - `finish_icp_deposit(id)` is for the depositor or an operator, and
//!   credits the depositor. The CMC answers a repeated notify with the same
//!   result, and the entry is taken off the list after the reply and before
//!   the credit, so a deposit is credited once; a finish that finds it
//!   already credited reports the depositor's balance, not an error.
//! - One attempt at a time takes a deposit forward (`claim`): a finish
//!   that comes while another is waiting on the ledger or the CMC is
//!   refused and told to come again. Until 2026-11 two could run at once,
//!   and each read its reply as the whole story. A replay the ledger
//!   refused (`TemporarilyUnavailable`, say) dropped the entry while the
//!   first transfer was still out; when that one came back with its block
//!   the ICP was the CMC's, the cycles came, and there was no entry left
//!   to credit them to.
//!
//! The ICP ledger's and the CMC's interfaces, and what their replies say,
//! are ic_custody's (`icrc`, `cmc`, `outcome`).

use crate::tenancy;
use candid::{CandidType, Nat, Principal};
use ic_custody::cmc::{classify_notify, top_up_subaccount, NotifyTopUpArg, Notified, TOP_UP_MEMO};
use ic_custody::icrc::{Account, TransferFromArgs};
use ic_custody::journal::{Attempt, Claim, Entry, Id, Journal, Keys, Refusal};
use ic_custody::outcome::{classify_transfer_from, Moved};
use ic_dev_kit_rs::intercanister;
use serde::{Deserialize, Serialize};

/// Mainnet ICP ledger and cycles minting canister (the same ids an NNS
/// install gives a local replica). Overridable through META.
pub use ic_custody::cmc::{CMC, ICP_LEDGER};
/// The ICP ledger's transfer fee, in e8s.
pub const ICP_FEE: u64 = 10_000;
/// Smallest deposit, in e8s (0.01 ICP): far above the fee, which the CMC
/// takes again if it has to refund.
pub const MIN_DEPOSIT: u64 = 1_000_000;

const IDS_KEY: &str = "tenancy:icp_ids";
const PENDING_KEY: &str = "tenancy:icp_pending";

#[derive(Serialize, Deserialize)]
struct Ids {
    ledger: String,
    cmc: String,
}

/// (ICP ledger, CMC).
pub fn ids() -> (Principal, Principal) {
    let parse = |t: &str| Principal::from_text(t).ok();
    crate::kv::get_json::<Ids>(IDS_KEY)
        .and_then(|i| Some((parse(&i.ledger)?, parse(&i.cmc)?)))
        .unwrap_or_else(|| (Principal::from_text(ICP_LEDGER).unwrap(), Principal::from_text(CMC).unwrap()))
}

pub fn set_ids(ledger: Principal, cmc: Principal) {
    crate::kv::set_json(
        IDS_KEY,
        &Ids {
            ledger: ledger.to_text(),
            cmc: cmc.to_text(),
        },
    );
}

// --- deposits in flight -------------------------------------------------------

/// A deposit that has not been credited or settled yet.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PendingIcpDeposit {
    /// Also the transfer's `created_at_time`, which makes a replay of it
    /// idempotent on the ICP ledger.
    pub id: u64,
    /// The ledger block of the transfer to the CMC, once known.
    pub block_index: Option<u64>,
    pub who: Principal,
    pub e8s: u64,
    pub at_ns: u64,
    /// The last failure, if a step failed.
    pub last_error: Option<String>,
    /// The ICP ledger and CMC this deposit started with. Every retry uses
    /// these, not the current `set_icp_ledgers` pair: a replay must repeat
    /// the original transfer exactly (or the ledger's dedup cannot see it,
    /// and it could pull the allowance again), and a block is only
    /// meaningful to the CMC it was paid to.
    pub ledger: Principal,
    pub cmc: Principal,
    /// An attempt's transfer had an unknown outcome, so the ICP may be the
    /// CMC's: from then on a refusal is no proof that nothing moved, and
    /// only the transfer's block (or the operator) settles it.
    #[serde(default)]
    pub uncertain: bool,
    /// An attempt has sent the transfer and not yet handled its reply.
    /// Stable: an upgrade drops the reply of a call that is out. The next
    /// attempt that finds it set marks the deposit uncertain first.
    #[serde(default)]
    pub in_flight: bool,
}

/// A deposit no retry can finish, kept for the operator.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FailedIcpDeposit {
    pub id: u64,
    pub block_index: Option<u64>,
    pub who: Principal,
    pub e8s: u64,
    pub error: String,
    pub at_ns: u64,
    /// Where it was: what the operator needs to look it up.
    pub ledger: Principal,
    pub cmc: Principal,
}

/// A credited deposit, remembered to answer a late finish.
#[derive(Serialize, Deserialize, Clone)]
pub struct Credited {
    id: u64,
    who: Principal,
}

impl Id for PendingIcpDeposit {
    fn id(&self) -> u64 {
        self.id
    }
}

impl Id for FailedIcpDeposit {
    fn id(&self) -> u64 {
        self.id
    }
}

impl Id for Credited {
    fn id(&self) -> u64 {
        self.id
    }
}

impl Entry for PendingIcpDeposit {
    type Settled = Credited;
    type Failed = FailedIcpDeposit;

    fn attempt(&mut self) -> Attempt<'_> {
        Attempt { last_error: &mut self.last_error, uncertain: &mut self.uncertain, in_flight: &mut self.in_flight }
    }

    fn settled(&self) -> Credited {
        Credited { id: self.id, who: self.who }
    }

    fn failed(&self, error: &str, at_ns: u64) -> FailedIcpDeposit {
        FailedIcpDeposit {
            id: self.id,
            block_index: self.block_index,
            who: self.who,
            e8s: self.e8s,
            error: error.to_string(),
            at_ns,
            ledger: self.ledger,
            cmc: self.cmc,
        }
    }
}

const FAILED_KEY: &str = "tenancy:icp_failed";
const CREDITED_KEY: &str = "tenancy:icp_credited";
const LAST_ID_KEY: &str = "tenancy:icp_last_id";
/// How many credited deposits are remembered, to answer a late finish.
const CREDITED_KEEP: usize = 200;

/// The deposits in flight, under the META keys they have always had.
const JOURNAL: Journal<PendingIcpDeposit> = Journal::new(
    &crate::Meta,
    Keys { pending: PENDING_KEY, failed: FAILED_KEY, settled: CREDITED_KEY, last_id: LAST_ID_KEY },
    CREDITED_KEEP,
);

/// The deposits not yet settled. A stored list that does not decode is an
/// error that names its key, never an empty list (the journal's rule, as
/// for every read of it below).
pub fn pending() -> Result<Vec<PendingIcpDeposit>, String> {
    JOURNAL.pending()
}

pub fn failed() -> Result<Vec<FailedIcpDeposit>, String> {
    JOURNAL.failed()
}

/// What a reply came to, `message`, and with it that the journal could not
/// record it, if it could not: the deposit is then as it was, pending, for
/// `finish_icp_deposit` once the journal reads again.
fn noted<T>(recorded: Result<T, String>, message: String) -> String {
    match recorded {
        Ok(_) => message,
        Err(e) => format!("{message}; and the deposit's record could not be brought up to date: {e}"),
    }
}

// --- outcomes ------------------------------------------------------------------

/// Settle deposit `id` on its notify outcome. Returns the depositor's new
/// balance when credited -- now, or already by a concurrent finish.
fn settle(id: u64, outcome: Notified) -> Result<u64, String> {
    match outcome {
        // A journal that cannot be read leaves the deposit pending with
        // its block, uncredited: a later finish notifies again, and the
        // CMC answers a block it has minted for with the same cycles.
        Notified::Cycles(cycles) => match JOURNAL.settle(id)? {
            Some(p) => Ok(tenancy::credit(&p.who, cycles).balance),
            None => JOURNAL
                .settled(id)?
                .map(|c| tenancy::get_account(&c.who).balance)
                .ok_or_else(|| format!("no pending ICP deposit {id}")),
        },
        Notified::Refunded(reason) => {
            let taken = JOURNAL.take(id);
            Err(noted(taken, format!("the cycles minting canister refunded the ICP (less a fee): {reason}")))
        }
        Notified::Retry(e) => {
            let updated = JOURNAL.update(id, |p| p.last_error = Some(e.clone()));
            Err(noted(updated, format!(
                "{e}; the ICP is with the cycles minting canister, finish with finish_icp_deposit({id})"
            )))
        }
        Notified::Permanent(e) => match JOURNAL.fail(id, &e) {
            Ok(_) => Err(format!("{e}; recorded in failed_icp_deposits for the operator")),
            Err(j) => Err(format!("{e}; it stays pending, since the failed deposits could not be read to record it there: {j}")),
        },
    }
}

// --- the calls -------------------------------------------------------------------

async fn transfer(p: &PendingIcpDeposit) -> Moved {
    let me = ic_cdk::api::canister_self();
    let reply = intercanister::call(
        p.ledger,
        "icrc2_transfer_from",
        (TransferFromArgs {
            spender_subaccount: None,
            from: Account::of(p.who),
            to: Account {
                owner: p.cmc,
                subaccount: Some(top_up_subaccount(&me)),
            },
            amount: Nat::from(p.e8s),
            fee: None,
            memo: Some(TOP_UP_MEMO.to_le_bytes().to_vec()),
            // Identical on every replay: what makes a replay idempotent.
            created_at_time: Some(p.id),
        },),
    )
    .await;
    classify_transfer_from(reply, "ICP ledger")
}

async fn notify(cmc: Principal, block: u64) -> Notified {
    let reply = intercanister::call(
        cmc,
        "notify_top_up",
        (NotifyTopUpArg {
            block_index: block,
            canister_id: ic_cdk::api::canister_self(),
        },),
    )
    .await;
    classify_notify(reply)
}

/// Claim deposit `id` for one attempt (`ic_custody::journal`), or say
/// that another has it.
fn claim(id: u64) -> Result<Claim, String> {
    JOURNAL
        .claim(id)
        .ok_or_else(|| format!("ICP deposit {id} is being finished by an earlier call; ask again when it has answered (finish_icp_deposit({id}))"))
}

/// Record what deposit `id`'s transfer to the CMC came to: its block, or
/// why there is none yet.
fn after_transfer(id: u64, moved: Moved) -> Result<u64, String> {
    let unknown = |e: &str| format!("{e}; the transfer's outcome is unknown, finish_icp_deposit({id}) replays it safely");
    match moved {
        Moved::Block(n) => match u64::try_from(n.0) {
            // A block the journal cannot record is not notified for: the
            // deposit stays pending and marked out, and a finish replays
            // the transfer, which the ledger answers with this block.
            Ok(b) => {
                JOURNAL.update(id, |p| {
                    p.block_index = Some(b);
                    p.last_error = None;
                    p.in_flight = false;
                })?;
                Ok(b)
            }
            Err(_) => {
                let e = "ledger block index out of range";
                let recorded = JOURNAL.note_error(id, e, true);
                Err(noted(recorded, unknown(e)))
            }
        },
        Moved::Refused(e) => match JOURNAL.refused(id, &e) {
            Ok(Refusal::Dropped(_)) => Err(e),
            Ok(Refusal::Kept) => Err(format!(
                "{e}; an earlier attempt's outcome is unknown, so this refusal does not show that \
                 nothing moved. It stays pending: finish_icp_deposit({id}) again, and past the \
                 ledger's dedup window it goes to the operator"
            )),
            Err(j) => Err(noted::<()>(Err(j), e)),
        },
        Moved::Unknown(e) => {
            let recorded = JOURNAL.note_error(id, &e, true);
            Err(noted(recorded, unknown(&e)))
        }
        Moved::Lost(e) => match JOURNAL.fail(id, &e) {
            Ok(_) => Err(format!("{e}; recorded in failed_icp_deposits for the operator")),
            Err(j) => Err(format!("{e}; it stays pending, since the failed deposits could not be read to record it there: {j}")),
        },
    }
}

/// Start an attempt on deposit `id`'s transfer, right before the call:
/// marked out, so an upgrade that drops its reply leaves the deposit
/// uncertain for the next attempt. A replay (`again`: a finish) is of a
/// transfer an earlier attempt made whose outcome was not a refusal, which
/// would have dropped the deposit: it may have reached the CMC, so the
/// deposit is uncertain from here on whatever its marks say. One stored
/// before the marks existed has none.
fn begin_transfer(id: u64, again: bool) -> Result<PendingIcpDeposit, String> {
    if again {
        JOURNAL.update(id, |p| p.uncertain = true)?;
    }
    JOURNAL.begin_attempt(id)?.ok_or_else(|| format!("no pending ICP deposit {id}"))
}

/// Take pending deposit `id` as far as it will go: the transfer if its
/// block is not known yet, then the notify and the credit. One attempt at
/// a time: what a reply means for the entry holds only while no other
/// attempt is waiting on one. `again` for a finish, which replays.
async fn advance(id: u64, again: bool) -> Result<u64, String> {
    let _claim = claim(id)?;
    let p = JOURNAL.get(id)?.ok_or_else(|| format!("no pending ICP deposit {id}"))?;
    let block = match p.block_index {
        Some(b) => b,
        None => {
            let p = begin_transfer(id, again)?;
            after_transfer(id, transfer(&p).await)?
        }
    };
    settle(id, notify(p.cmc, block).await)
}

/// Pull `e8s` ICP the caller approved on the ICP ledger, convert it to
/// cycles through the CMC, and credit them. Returns the new balance.
pub async fn deposit_from_icp(who: Principal, e8s: u64) -> Result<u64, String> {
    if who == Principal::anonymous() {
        return Err("sign in first: the anonymous principal cannot hold a balance".into());
    }
    if e8s < MIN_DEPOSIT {
        return Err(format!("deposit at least {MIN_DEPOSIT} e8s (0.01 ICP)"));
    }
    let id = JOURNAL.next_id()?;
    let (ledger, cmc) = ids();
    // Recorded before anything moves, so no outcome goes unrecorded; the
    // ledger and CMC with it, so a later set_icp_ledgers cannot redirect it.
    JOURNAL.add(PendingIcpDeposit {
        id,
        block_index: None,
        who,
        e8s,
        at_ns: crate::clock::now_ns(),
        last_error: None,
        ledger,
        cmc,
        uncertain: false,
        in_flight: false,
    })?;
    advance(id, false).await
}

/// Retry pending deposit `id`: replay its transfer if the outcome was
/// unknown, then notify and credit. For the depositor or an operator, so no
/// one else can spend this canister's cycles on retries. Credits the
/// depositor; returns their balance.
pub async fn finish_icp_deposit(caller: Principal, operator: bool, id: u64) -> Result<u64, String> {
    match JOURNAL.get(id)? {
        Some(p) if p.who == caller || operator => advance(id, true).await,
        Some(_) => Err("only the depositor or an operator may finish this ICP deposit".into()),
        None => match JOURNAL.settled(id)?.map(|c| c.who) {
            Some(who) if who == caller || operator => Ok(tenancy::get_account(&who).balance),
            _ => Err(format!("no pending ICP deposit {id}")),
        },
    }
}

/// Is deposit `id` one `who` made, pending or credited? What
/// `finish_icp_deposit` asks of a caller who is no operator. No one made
/// a deposit in a list that cannot be read.
pub fn is_depositor(id: u64, who: &Principal) -> bool {
    JOURNAL.get(id).is_ok_and(|p| p.is_some_and(|p| p.who == *who)) || JOURNAL.settled(id).is_ok_and(|c| c.is_some_and(|c| c.who == *who))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(n: u8) -> Principal {
        Principal::from_slice(&[n; 8])
    }

    fn pend(id: u64, block: Option<u64>, who: Principal) {
        let (ledger, cmc) = ids();
        JOURNAL.add(PendingIcpDeposit { id, block_index: block, who, e8s: MIN_DEPOSIT, at_ns: 0, last_error: None, ledger, cmc, uncertain: false, in_flight: false }).unwrap();
    }

    /// A deposit keeps the ledger and CMC it started with, and so does its
    /// failure record, whatever set_icp_ledgers says later.
    #[test]
    fn a_deposit_keeps_its_ledger_and_cmc() {
        let who = p(63);
        pend(11, None, who);
        let (old_ledger, old_cmc) = ids();
        set_ids(p(70), p(71));
        assert_eq!(ids(), (p(70), p(71)));
        let d = JOURNAL.get(11).unwrap().unwrap();
        assert_eq!((d.ledger, d.cmc), (old_ledger, old_cmc));
        JOURNAL.fail(11, "lost").unwrap();
        let f = &failed().unwrap()[0];
        assert_eq!((f.ledger, f.cmc), (old_ledger, old_cmc));
    }

    #[test]
    fn ids_are_unique_even_within_one_instant() {
        crate::clock::set_test_now(1_000);
        let (a, b) = (JOURNAL.next_id().unwrap(), JOURNAL.next_id().unwrap());
        assert_eq!((a, b), (1_000, 1_001));
        crate::clock::set_test_now(5_000);
        assert_eq!(JOURNAL.next_id().unwrap(), 5_000);
    }

    #[test]
    fn a_notified_deposit_credits_once_and_a_late_finish_sees_the_credit() {
        let who = p(61);
        pend(7, Some(70), who);
        let before = tenancy::get_account(&who).balance;
        assert_eq!(settle(7, Notified::Cycles(3_000)).unwrap(), before + 3_000);
        // A concurrent finish settling the same deposit credits nothing more,
        // and reports the balance rather than an error.
        assert_eq!(settle(7, Notified::Cycles(3_000)).unwrap(), before + 3_000);
        assert_eq!(tenancy::get_account(&who).balance, before + 3_000);
        assert!(pending().unwrap().is_empty());
        assert!(settle(99, Notified::Cycles(1)).is_err());
    }

    /// A second attempt on a deposit is refused while the first is out,
    /// and taken again once it has ended.
    #[test]
    fn one_attempt_at_a_time_takes_a_deposit_forward() {
        let first = claim(21).unwrap();
        let e = claim(21).unwrap_err();
        assert!(e.contains("is being finished by an earlier call"), "{e}");
        assert!(claim(21).is_err(), "a refused claim leaves the one that holds in place");
        // Another deposit is not held by it.
        drop(claim(22).unwrap());
        drop(first);
        drop(claim(21).unwrap());
        // The attempt itself: refused before it reads or changes the entry.
        pend(23, Some(230), p(64));
        let held = claim(23).unwrap();
        let e = futures::executor::block_on(advance(23, true)).unwrap_err();
        assert!(e.contains("is being finished by an earlier call"), "{e}");
        assert_eq!(JOURNAL.get(23).unwrap().unwrap().last_error, None);
        drop(held);
    }

    #[test]
    fn retry_stays_pending_refund_drops_permanent_moves_to_failed() {
        let who = p(62);
        pend(8, Some(80), who);
        let err = settle(8, Notified::Retry("Processing".into())).unwrap_err();
        assert!(err.contains("finish_icp_deposit(8)"), "{err}");
        assert_eq!(JOURNAL.get(8).unwrap().unwrap().last_error.as_deref(), Some("Processing"));
        pend(9, Some(90), who);
        assert!(settle(9, Notified::Refunded("too small".into())).unwrap_err().contains("refunded"));
        pend(10, Some(100), who);
        assert!(settle(10, Notified::Permanent("too old".into())).unwrap_err().contains("failed_icp_deposits"));
        assert_eq!(pending().unwrap().iter().map(|p| p.id).collect::<Vec<_>>(), vec![8]);
        let f = failed().unwrap();
        assert_eq!((f.len(), f[0].id, f[0].block_index, f[0].error.as_str()), (1, 10, Some(100), "too old"));
        assert_eq!(tenancy::get_account(&who).balance, 0);
    }

    fn block(n: u64) -> Moved {
        Moved::Block(Nat::from(n))
    }

    /// A first attempt's transfer refused outright drops the deposit:
    /// nothing moved. One whose block comes back records it and stays
    /// pending for the notify.
    #[test]
    fn a_transfer_refused_outright_drops_the_deposit_and_a_block_is_kept() {
        pend(31, None, p(65));
        JOURNAL.begin_attempt(31).unwrap().unwrap();
        assert_eq!(after_transfer(31, Moved::Refused("InsufficientAllowance".into())), Err("InsufficientAllowance".into()));
        assert!(JOURNAL.get(31).unwrap().is_none());
        pend(32, None, p(65));
        JOURNAL.begin_attempt(32).unwrap().unwrap();
        assert_eq!(after_transfer(32, block(320)), Ok(320));
        let d = JOURNAL.get(32).unwrap().unwrap();
        assert_eq!((d.block_index, d.in_flight), (Some(320), false));
    }

    /// After an unknown outcome a refused replay drops nothing: the first
    /// transfer may have reached the CMC. The replay that finds its block
    /// records it.
    #[test]
    fn a_refusal_after_an_unknown_outcome_keeps_the_deposit() {
        pend(33, None, p(66));
        JOURNAL.begin_attempt(33).unwrap().unwrap();
        assert!(after_transfer(33, Moved::Unknown("reply lost".into())).unwrap_err().contains("finish_icp_deposit(33)"));
        JOURNAL.begin_attempt(33).unwrap().unwrap();
        let e = after_transfer(33, Moved::Refused("TemporarilyUnavailable".into())).unwrap_err();
        assert!(e.contains("does not show that nothing moved"), "{e}");
        let still = JOURNAL.get(33).unwrap().unwrap();
        assert!(still.uncertain && !still.in_flight);
        assert_eq!(still.last_error.as_deref(), Some("TemporarilyUnavailable"));
        JOURNAL.begin_attempt(33).unwrap().unwrap();
        assert_eq!(after_transfer(33, block(330)), Ok(330));
        assert_eq!(JOURNAL.get(33).unwrap().unwrap().block_index, Some(330));
    }

    /// An attempt whose reply an upgrade dropped leaves the deposit
    /// uncertain for the next, whose refusal then drops nothing.
    #[test]
    fn an_attempt_cut_off_before_its_reply_leaves_the_deposit_uncertain() {
        pend(34, None, p(67));
        assert!(JOURNAL.begin_attempt(34).unwrap().unwrap().in_flight);
        // The upgrade: the reply is never handled.
        assert!(JOURNAL.begin_attempt(34).unwrap().unwrap().uncertain);
        assert!(after_transfer(34, Moved::Refused("BadFee".into())).is_err());
        assert!(JOURNAL.get(34).unwrap().is_some(), "kept for a replay that finds its block");
        // A block index past u64 is an unknown outcome, never a credit.
        pend(35, None, p(67));
        JOURNAL.begin_attempt(35).unwrap().unwrap();
        assert!(after_transfer(35, Moved::Block(Nat::from(u128::MAX))).unwrap_err().contains("out of range"));
        assert!(JOURNAL.get(35).unwrap().unwrap().uncertain);
        // Past the dedup window: the operator's.
        assert!(after_transfer(35, Moved::Lost("too old".into())).unwrap_err().contains("failed_icp_deposits"));
        assert!(failed().unwrap().iter().any(|f| f.id == 35));
    }

    /// A deposit stored before the attempt marks existed has neither. A
    /// finish of one still waiting for its block replays a transfer whose
    /// outcome was unknown (a refusal would have dropped it), so its
    /// refusal drops nothing; the deposit's own first attempt is as before.
    #[test]
    fn a_finish_replays_as_uncertain_a_deposit_from_before_the_marks() {
        let old = r#"{"id":36,"block_index":null,"who":"aaaaa-aa","e8s":1000000,"at_ns":0,"last_error":"reply lost","ledger":"aaaaa-aa","cmc":"aaaaa-aa"}"#;
        let d: PendingIcpDeposit = serde_json::from_str(old).unwrap();
        assert!(!d.uncertain && !d.in_flight);
        JOURNAL.add(d).unwrap();
        assert!(begin_transfer(36, true).unwrap().uncertain);
        let e = after_transfer(36, Moved::Refused("TemporarilyUnavailable".into())).unwrap_err();
        assert!(e.contains("does not show that nothing moved"), "{e}");
        assert!(JOURNAL.get(36).unwrap().is_some());
        pend(37, None, p(68));
        assert!(!begin_transfer(37, false).unwrap().uncertain);
        assert_eq!(after_transfer(37, Moved::Refused("InsufficientAllowance".into())), Err("InsufficientAllowance".into()));
        assert!(JOURNAL.get(37).unwrap().is_none());
    }

    /// A list of deposits that does not decode is a refusal wherever it is
    /// read, never an empty list: no cycles are credited on it, and the
    /// deposit stays pending with its block for a later finish.
    #[test]
    fn deposits_that_do_not_decode_are_a_refusal_and_never_written_over() {
        let who = p(80);
        pend(9_080, Some(800), who);
        let before = tenancy::get_account(&who).balance;
        crate::kv::set_bytes(CREDITED_KEY, b"{".to_vec());
        let e = settle(9_080, Notified::Cycles(5)).unwrap_err();
        assert!(e.contains(CREDITED_KEY) && e.contains("does not decode"), "{e}");
        assert_eq!(tenancy::get_account(&who).balance, before, "nothing credited");
        assert_eq!(JOURNAL.get(9_080).unwrap().unwrap().block_index, Some(800), "still pending, with its block");
        crate::kv::remove(CREDITED_KEY);
        crate::kv::set_bytes(FAILED_KEY, b"{".to_vec());
        let e = settle(9_080, Notified::Permanent("too old".into())).unwrap_err();
        assert!(e.contains("too old") && e.contains("stays pending") && e.contains(FAILED_KEY), "{e}");
        assert!(JOURNAL.get(9_080).unwrap().is_some());
        crate::kv::remove(FAILED_KEY);
        let good = crate::kv::get_bytes(PENDING_KEY).unwrap();
        crate::kv::set_bytes(PENDING_KEY, b"oops".to_vec());
        assert!(pending().unwrap_err().contains(PENDING_KEY));
        let e = settle(9_080, Notified::Retry("Processing".into())).unwrap_err();
        assert!(e.contains("Processing") && e.contains(PENDING_KEY), "{e}");
        assert!(settle(9_080, Notified::Cycles(5)).is_err());
        assert!(after_transfer(9_080, Moved::Block(Nat::from(1u64))).is_err());
        assert!(begin_transfer(9_080, true).is_err());
        assert!(futures::executor::block_on(finish_icp_deposit(who, true, 9_080)).is_err());
        assert!(!is_depositor(9_080, &who));
        assert_eq!(crate::kv::get_bytes(PENDING_KEY), Some(b"oops".to_vec()));
        assert_eq!(tenancy::get_account(&who).balance, before);
        crate::kv::set_bytes(PENDING_KEY, good);
        assert_eq!(settle(9_080, Notified::Cycles(5)), Ok(before + 5));
    }
}
