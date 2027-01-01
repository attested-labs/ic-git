//! Turning ICP into a canister's cycles through the cycles minting canister
//! (CMC): transfer the ICP to the CMC's account for the canister, under the
//! top-up memo, then `notify_top_up` with the transfer's block. The CMC
//! mints the cycles into the canister and answers how many. Mirrored by
//! hand from the CMC's candid.
//!
//! A notify can be repeated: the CMC answers a block it has already
//! processed with the same result, so a notify whose reply was lost is
//! settled by asking again, and the cycles are minted once.

use candid::{CandidType, Nat, Principal};
use serde::Deserialize;

/// The ICP ledger and the CMC on mainnet: NNS canisters 2 and 4, the same
/// ids an NNS install gives a local replica.
pub const ICP_LEDGER: &str = "ryjl3-tyaaa-aaaaa-aaaba-cai";
pub const CMC: &str = "rkp4c-7iaaa-aaaaa-aaaca-cai";

/// The memo the CMC requires on a top-up transfer: "TPUP", as the ICP
/// ledger's u64 memo in little-endian bytes (what an ICRC-1/2 transfer
/// carries in its memo field).
pub const TOP_UP_MEMO: u64 = 0x5055_5054;

/// The CMC subaccount for topping up `canister`: the principal's length,
/// then its bytes, zero-padded to 32 (the CMC's principal_to_subaccount).
pub fn top_up_subaccount(canister: &Principal) -> Vec<u8> {
    let bytes = canister.as_slice();
    let mut sub = vec![0u8; 32];
    sub[0] = bytes.len() as u8;
    sub[1..=bytes.len()].copy_from_slice(bytes);
    sub
}

/// `notify_top_up`'s argument.
#[derive(CandidType, Clone, Debug)]
pub struct NotifyTopUpArg {
    pub block_index: u64,
    pub canister_id: Principal,
}

/// `notify_top_up`'s refusals.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum NotifyError {
    Refunded { reason: String, block_index: Option<u64> },
    Processing,
    TransactionTooOld(u64),
    InvalidTransaction(String),
    Other { error_code: u64, error_message: String },
}

/// What a `notify_top_up` came to.
#[derive(Clone, Debug, PartialEq)]
pub enum Notified {
    /// The cycles the CMC minted into the canister.
    Cycles(u64),
    /// The CMC sent the ICP back, less a fee: no cycles, ever.
    Refunded(String),
    /// Worth asking again: `Processing`, a transient or unknown error.
    Retry(String),
    /// No notify can succeed: the block is too old, or not a top-up.
    Permanent(String),
}

/// What a `notify_top_up`'s reply says. A reply that did not come back, or
/// did not decode, is a retry: the notify can be repeated.
pub fn classify_notify(reply: Result<Result<Nat, NotifyError>, String>) -> Notified {
    match reply {
        Ok(Ok(n)) => match u64::try_from(n.0) {
            Ok(c) => Notified::Cycles(c),
            Err(_) => Notified::Retry("notify_top_up: cycles amount out of range".into()),
        },
        Ok(Err(NotifyError::Refunded { reason, .. })) => Notified::Refunded(reason),
        Ok(Err(e @ (NotifyError::TransactionTooOld(_) | NotifyError::InvalidTransaction(_)))) => {
            Notified::Permanent(format!("notify_top_up: {e:?}"))
        }
        Ok(Err(e)) => Notified::Retry(format!("notify_top_up: {e:?}")),
        Err(e) => Notified::Retry(format!("notify_top_up call: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_top_up_subaccount_and_memo_match_the_cmc() {
        // umobs-yiaaa-aaaab-agyrq-cai: 10 bytes, length first, zero padded.
        let c = Principal::from_text("umobs-yiaaa-aaaab-agyrq-cai").unwrap();
        let sub = top_up_subaccount(&c);
        assert_eq!(sub.len(), 32);
        assert_eq!(sub[0] as usize, c.as_slice().len());
        assert_eq!(&sub[1..=c.as_slice().len()], c.as_slice());
        assert!(sub[1 + c.as_slice().len()..].iter().all(|b| *b == 0));
        // "TPUP" as the ledger's u64 memo, 1347768404.
        assert_eq!(TOP_UP_MEMO, 1_347_768_404);
        assert_eq!(&TOP_UP_MEMO.to_le_bytes()[..4], b"TPUP");
    }

    /// The ICP ledger is NNS canister 2 and the CMC canister 4 (subnet-local
    /// ids 0x..02 and 0x..04, class 0x0101). Pinned by bytes, because a
    /// typo in the text form either fails to parse or names another
    /// canister.
    #[test]
    fn the_mainnet_ids_are_the_nns_ledger_and_cmc() {
        let nns = |n: u8| Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, n, 1, 1]);
        assert_eq!(Principal::from_text(ICP_LEDGER).unwrap(), nns(2));
        assert_eq!(Principal::from_text(CMC).unwrap(), nns(4));
    }

    #[test]
    fn notify_outcomes_are_told_apart() {
        assert_eq!(classify_notify(Ok(Ok(Nat::from(9u64)))), Notified::Cycles(9));
        assert!(matches!(classify_notify(Ok(Ok(Nat::from(u128::MAX)))), Notified::Retry(_)));
        assert!(matches!(classify_notify(Ok(Err(NotifyError::Processing))), Notified::Retry(_)));
        assert!(matches!(
            classify_notify(Ok(Err(NotifyError::Other { error_code: 1, error_message: "x".into() }))),
            Notified::Retry(_)
        ));
        assert!(matches!(classify_notify(Ok(Err(NotifyError::TransactionTooOld(3)))), Notified::Permanent(_)));
        assert!(matches!(classify_notify(Ok(Err(NotifyError::InvalidTransaction("bad".into())))), Notified::Permanent(_)));
        assert!(matches!(
            classify_notify(Ok(Err(NotifyError::Refunded { reason: "r".into(), block_index: None }))),
            Notified::Refunded(_)
        ));
        assert!(matches!(classify_notify(Err("call failed".into())), Notified::Retry(_)));
    }
}
