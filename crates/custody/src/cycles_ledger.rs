//! The cycles ledger's `withdraw`, which turns a ledger balance into a
//! canister's own cycles: the one call it has beyond ICRC-1 and ICRC-2
//! (icrc.rs) that a canister funding itself makes. Mirrored by hand from
//! the cycles ledger's candid.

use candid::{CandidType, Nat, Principal};
use serde::Deserialize;

/// The cycles ledger on mainnet.
pub const CYCLES_LEDGER: &str = "um5iw-rqaaa-aaaaq-qaaba-cai";

/// `withdraw`'s argument: send `amount` cycles of `from_subaccount` to the
/// canister `to`.
#[derive(CandidType, Clone, Debug)]
pub struct WithdrawArgs {
    pub amount: Nat,
    pub from_subaccount: Option<Vec<u8>>,
    pub to: Principal,
    pub created_at_time: Option<u64>,
}

/// Why the cycles could not be delivered to the receiving canister, as the
/// system said it.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum RejectionCode {
    NoError,
    SysFatal,
    SysTransient,
    DestinationInvalid,
    CanisterReject,
    CanisterError,
    Unknown,
}

/// `withdraw`'s refusals.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum WithdrawError {
    BadFee { expected_fee: Nat },
    InsufficientFunds { balance: Nat },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    TemporarilyUnavailable,
    Duplicate { duplicate_of: Nat },
    FailedToWithdraw { fee_block: Option<Nat>, rejection_code: RejectionCode, rejection_reason: String },
    GenericError { error_code: Nat, message: String },
    InvalidReceiver { receiver: Principal },
}
