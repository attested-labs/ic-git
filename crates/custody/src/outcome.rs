//! What a ledger's reply says moved. A transfer's reply is one of four
//! things, and a canister that holds funds for others must tell them apart,
//! because each asks for something different of its books:
//!
//! - it happened, at a block -- now, or, for a replay, the first time
//!   (`Duplicate { duplicate_of }`);
//! - the ledger refused it, and nothing moved;
//! - the reply was lost, or did not decode: it may have happened, and the
//!   only way to know is to replay it with the same `created_at_time`;
//! - a replay past the ledger's dedup window (`TooOld`): whether the first
//!   attempt happened can no longer be learned from the ledger's answer.

use crate::icrc::{TransferError, TransferFromError};
use candid::Nat;

/// What a transfer on a ledger came to.
#[derive(Clone, Debug, PartialEq)]
pub enum Moved {
    /// It happened, now or (for a replay) before, at this block.
    Block(Nat),
    /// Definitely refused: nothing moved.
    Refused(String),
    /// The reply was lost or undecodable: replay it.
    Unknown(String),
    /// A replay past the ledger's dedup window: whether the first attempt
    /// happened can no longer be told from here.
    Lost(String),
}

/// What a reply to `method` on `ledger` says, given how to recognize its
/// two refusals that are not refusals: a duplicate, which is the first
/// transfer's block, and too old, which says nothing either way. `ledger`
/// names it in the messages ("ledger", "ICP ledger").
pub fn classify<E: std::fmt::Debug>(
    reply: Result<Result<Nat, E>, String>,
    ledger: &str,
    method: &str,
    duplicate_of: impl Fn(&E) -> Option<Nat>,
    is_too_old: impl Fn(&E) -> bool,
) -> Moved {
    match reply {
        Ok(Ok(block)) => Moved::Block(block),
        Ok(Err(e)) => match duplicate_of(&e) {
            Some(block) => Moved::Block(block),
            None if is_too_old(&e) => Moved::Lost(format!("the {method} is too old to replay on the {ledger}")),
            None => Moved::Refused(format!("{ledger} {method}: {e:?}")),
        },
        Err(e) => Moved::Unknown(format!("{ledger} {method} call: {e}")),
    }
}

/// What an `icrc1_transfer` reply says.
pub fn classify_transfer(reply: Result<Result<Nat, TransferError>, String>, ledger: &str) -> Moved {
    classify(
        reply,
        ledger,
        "transfer",
        |e| match e {
            TransferError::Duplicate { duplicate_of } => Some(duplicate_of.clone()),
            _ => None,
        },
        |e| matches!(e, TransferError::TooOld),
    )
}

/// What an `icrc2_transfer_from` reply says.
pub fn classify_transfer_from(reply: Result<Result<Nat, TransferFromError>, String>, ledger: &str) -> Moved {
    classify(
        reply,
        ledger,
        "transfer_from",
        |e| match e {
            TransferFromError::Duplicate { duplicate_of } => Some(duplicate_of.clone()),
            _ => None,
        },
        |e| matches!(e, TransferFromError::TooOld),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(x: u64) -> Nat {
        Nat::from(x)
    }

    #[test]
    fn transfer_from_replies_are_told_apart() {
        let c = |r| classify_transfer_from(r, "ledger");
        assert_eq!(c(Ok(Ok(n(5)))), Moved::Block(n(5)));
        // A replay of a transfer that happened returns its block.
        assert_eq!(c(Ok(Err(TransferFromError::Duplicate { duplicate_of: n(5) }))), Moved::Block(n(5)));
        assert!(matches!(c(Ok(Err(TransferFromError::InsufficientAllowance { allowance: n(0) }))), Moved::Refused(_)));
        assert!(matches!(c(Ok(Err(TransferFromError::TemporarilyUnavailable))), Moved::Refused(_)));
        assert!(matches!(c(Ok(Err(TransferFromError::TooOld))), Moved::Lost(_)));
        assert!(matches!(c(Err("decode failed".into())), Moved::Unknown(_)));
    }

    #[test]
    fn transfer_replies_are_told_apart() {
        let c = |r| classify_transfer(r, "ledger");
        assert_eq!(c(Ok(Ok(n(1)))), Moved::Block(n(1)));
        assert_eq!(c(Ok(Err(TransferError::Duplicate { duplicate_of: n(2) }))), Moved::Block(n(2)));
        assert!(matches!(c(Ok(Err(TransferError::BadFee { expected_fee: n(3) }))), Moved::Refused(_)));
        assert!(matches!(c(Ok(Err(TransferError::TooOld))), Moved::Lost(_)));
        assert!(matches!(c(Err("lost".into())), Moved::Unknown(_)));
    }

    #[test]
    fn the_messages_name_the_ledger_and_the_method() {
        let refused = classify_transfer_from(Ok(Err(TransferFromError::TemporarilyUnavailable)), "ICP ledger");
        assert_eq!(refused, Moved::Refused("ICP ledger transfer_from: TemporarilyUnavailable".into()));
        let unknown = classify_transfer(Err("timeout".into()), "ledger");
        assert_eq!(unknown, Moved::Unknown("ledger transfer call: timeout".into()));
        let lost = classify_transfer(Ok(Err(TransferError::TooOld)), "ledger");
        assert_eq!(lost, Moved::Lost("the transfer is too old to replay on the ledger".into()));
    }
}
