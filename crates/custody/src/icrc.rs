//! The ICRC-1 and ICRC-2 ledger interface, as far as a canister holding
//! funds calls it: an account, a transfer, a transfer under an approval,
//! and an approval. Mirrored by hand from the standards' candid; a record's
//! fields are encoded by name, so their order here is the standard's.
//!
//! A transfer that may be replayed must name its `created_at_time`: the
//! ledger answers a second transfer with the same arguments and time,
//! within its dedup window (24 hours on the ICP and ck ledgers), with
//! `Duplicate { duplicate_of }`, the first one's block, rather than moving
//! the amount again. That is what makes a replay safe (journal.rs).

use candid::{CandidType, Nat, Principal};
use serde::{Deserialize, Serialize};

/// An account on an ICRC ledger: a principal, and one of its subaccounts
/// (`None` is the default one, all zeros).
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub owner: Principal,
    pub subaccount: Option<Vec<u8>>,
}

impl Account {
    /// The default account of `owner`.
    pub fn of(owner: Principal) -> Account {
        Account { owner, subaccount: None }
    }
}

/// `icrc1_transfer`'s argument.
#[derive(CandidType, Clone, Debug)]
pub struct TransferArg {
    pub from_subaccount: Option<Vec<u8>>,
    pub to: Account,
    pub amount: Nat,
    pub fee: Option<Nat>,
    pub memo: Option<Vec<u8>>,
    pub created_at_time: Option<u64>,
}

/// `icrc1_transfer`'s refusals.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum TransferError {
    BadFee { expected_fee: Nat },
    BadBurn { min_burn_amount: Nat },
    InsufficientFunds { balance: Nat },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    TemporarilyUnavailable,
    Duplicate { duplicate_of: Nat },
    GenericError { error_code: Nat, message: String },
}

/// `icrc2_transfer_from`'s argument.
#[derive(CandidType, Clone, Debug)]
pub struct TransferFromArgs {
    pub spender_subaccount: Option<Vec<u8>>,
    pub from: Account,
    pub to: Account,
    pub amount: Nat,
    pub fee: Option<Nat>,
    pub memo: Option<Vec<u8>>,
    pub created_at_time: Option<u64>,
}

/// `icrc2_transfer_from`'s refusals.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum TransferFromError {
    BadFee { expected_fee: Nat },
    BadBurn { min_burn_amount: Nat },
    InsufficientFunds { balance: Nat },
    InsufficientAllowance { allowance: Nat },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    Duplicate { duplicate_of: Nat },
    TemporarilyUnavailable,
    GenericError { error_code: Nat, message: String },
}

/// `icrc2_approve`'s argument.
#[derive(CandidType, Clone, Debug)]
pub struct ApproveArgs {
    pub from_subaccount: Option<Vec<u8>>,
    pub spender: Account,
    pub amount: Nat,
    pub expected_allowance: Option<Nat>,
    pub expires_at: Option<u64>,
    pub fee: Option<Nat>,
    pub memo: Option<Vec<u8>>,
    pub created_at_time: Option<u64>,
}

/// `icrc2_approve`'s refusals.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum ApproveError {
    BadFee { expected_fee: Nat },
    InsufficientFunds { balance: Nat },
    AllowanceChanged { current_allowance: Nat },
    Expired { ledger_time: u64 },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    Duplicate { duplicate_of: Nat },
    TemporarilyUnavailable,
    GenericError { error_code: Nat, message: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use candid::{decode_one, encode_one};

    /// What a ledger answers decodes into these: each refusal, by name.
    #[test]
    fn the_refusals_decode_as_the_ledger_encodes_them() {
        #[derive(CandidType)]
        enum Ledger {
            Duplicate { duplicate_of: Nat },
            TooOld,
        }
        let bytes = encode_one(Ledger::Duplicate { duplicate_of: Nat::from(7u64) }).unwrap();
        assert_eq!(decode_one::<TransferError>(&bytes).unwrap(), TransferError::Duplicate { duplicate_of: Nat::from(7u64) });
        assert_eq!(decode_one::<TransferFromError>(&bytes).unwrap(), TransferFromError::Duplicate { duplicate_of: Nat::from(7u64) });
        assert_eq!(decode_one::<ApproveError>(&bytes).unwrap(), ApproveError::Duplicate { duplicate_of: Nat::from(7u64) });
        let bytes = encode_one(Ledger::TooOld).unwrap();
        assert_eq!(decode_one::<TransferFromError>(&bytes).unwrap(), TransferFromError::TooOld);
    }

    #[test]
    fn an_account_round_trips() {
        let a = Account { owner: Principal::from_slice(&[1; 8]), subaccount: Some(vec![2; 32]) };
        assert_eq!(decode_one::<Account>(&encode_one(&a).unwrap()).unwrap(), a);
        assert_eq!(Account::of(a.owner).subaccount, None);
    }
}
