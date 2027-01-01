//! What the signer asks of the canister that holds it: where its state is
//! kept and what time it is ([`Host`], the store ic_custody's book uses
//! too), and the two things the canister decides for it ([`Owner`]).
//!
//! The state is a few JSON values under the keys the canister has always
//! used (`evm:config`, `evm:next_nonce`, `evm:deploy_log:<repo>`, `gas:float`,
//! ...): a canister that adopts this crate changes nothing in its stable
//! memory, and an upgrade to it needs no migration.

use serde::de::DeserializeOwned;
use serde::Serialize;

pub use ic_custody::Host;

/// What the canister holding the signer decides for it.
pub trait Owner {
    /// The float's sizes (`float::GasFloat`): its target, floor and margin,
    /// each a count of transactions at the cost per transaction. A send for
    /// a payer is refused when the signing account would hold less than
    /// every open hold and the margin.
    fn float_txs(&self) -> FloatTxs;
    /// Does a send of the canister's own wait for the send lock? While one
    /// does, only a send that takes the reserved turn (`Turn::Reserved`)
    /// may take the lock.
    fn reserved_waiting(&self) -> bool;
    /// The send lock was released: a send of the canister's own that waits
    /// for it may go now.
    fn lock_released(&self);
}

/// The float's sizes, each a count of transactions; none is 0.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct FloatTxs {
    pub target: Option<u32>,
    pub floor: Option<u32>,
    pub margin: Option<u32>,
}

/// A JSON value under `key`; `None` if absent or undecodable.
pub(crate) fn get_json<T: DeserializeOwned>(host: &dyn Host, key: &str) -> Option<T> {
    host.get(key).and_then(|b| serde_json::from_slice(&b).ok())
}

/// A JSON value under `key`, telling absent (`Ok(None)`) from present but
/// undecodable (`Err`): wherever a default would overwrite stored data, as
/// the deploy log's would.
pub(crate) fn try_get_json<T: DeserializeOwned>(host: &dyn Host, key: &str) -> Result<Option<T>, String> {
    match host.get(key) {
        None => Ok(None),
        Some(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| format!("stored value at {key} did not decode: {e}")),
    }
}

/// Store `value` as JSON under `key`. A value that does not encode is not
/// stored.
pub(crate) fn set_json<T: Serialize>(host: &dyn Host, key: &str, value: &T) {
    if let Ok(bytes) = serde_json::to_vec(value) {
        host.set(key, bytes);
    }
}

/// A host, an owner and a gas payer for tests: a map and a clock on the
/// heap of the test's thread, and a book of gas balances kept in it.
#[cfg(test)]
pub(crate) mod testing {
    use super::{FloatTxs, Host, Owner};
    use crate::Signer;
    use candid::Principal;
    use ic_custody::gas::{Book, GasCharge, GasHold, GasPayer, Keys, SignedTx};
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    thread_local! {
        static MAP: RefCell<BTreeMap<String, Vec<u8>>> = const { RefCell::new(BTreeMap::new()) };
        static NOW: Cell<u64> = const { Cell::new(1_700_000_000_000_000_000) };
    }

    pub struct TestHost;

    impl Host for TestHost {
        fn get(&self, key: &str) -> Option<Vec<u8>> {
            MAP.with(|m| m.borrow().get(key).cloned())
        }
        fn set(&self, key: &str, bytes: Vec<u8>) {
            MAP.with(|m| m.borrow_mut().insert(key.to_string(), bytes));
        }
        fn remove(&self, key: &str) {
            MAP.with(|m| m.borrow_mut().remove(key));
        }
        fn keys_with_prefix(&self, prefix: &str) -> Vec<String> {
            MAP.with(|m| m.borrow().keys().filter(|k| k.starts_with(prefix)).cloned().collect())
        }
        fn now_ns(&self) -> u64 {
            NOW.with(|n| n.get())
        }
    }

    pub struct TestOwner;

    impl Owner for TestOwner {
        fn float_txs(&self) -> FloatTxs {
            FloatTxs { target: Some(20), floor: Some(5), margin: Some(2) }
        }
        fn reserved_waiting(&self) -> bool {
            false
        }
        fn lock_released(&self) {}
    }

    /// The gas balances, with no markup, on one ledger for every chain.
    pub const BOOK: Book = Book::new(
        &TestHost,
        Keys { account: "gas:account:", charges: "gas:charges:", totals: "gas:totals:", holds: "gas:holds", last_hold: "gas:last_hold" },
        50,
    );

    pub fn ledger() -> Principal {
        Principal::from_slice(&[8; 29])
    }

    pub struct TestPayer;

    impl GasPayer for TestPayer {
        fn ledger_for_chain(&self, _chain_id: u64) -> Result<Principal, String> {
            Ok(ledger())
        }
        fn hold_amount(&self, gas_limit: u64, max_fee: u128) -> u128 {
            ic_custody::gas::hold_amount(gas_limit, max_fee, 0)
        }
        fn available(&self, ledger: &Principal, who: &Principal) -> Result<u128, String> {
            Ok(BOOK.account(ledger, who)?.available)
        }
        fn held(&self, ledger: &Principal) -> Result<u128, String> {
            BOOK.held(ledger)
        }
        fn reserve(&self, who: &Principal, ledger: Principal, gas_limit: u64, max_fee: u128) -> Result<GasHold, String> {
            BOOK.reserve(who, ledger, gas_limit, max_fee, 0)
        }
        fn attach(&self, hold_id: u64, tx_hash: &str, signed: SignedTx) -> Result<(), String> {
            BOOK.attach(hold_id, tx_hash, signed)
        }
        fn release(&self, hold_id: u64) -> Result<(), String> {
            BOOK.release(hold_id).map(|_| ())
        }
        fn holds(&self) -> Result<Vec<GasHold>, String> {
            BOOK.holds()
        }
        fn stale_holds(&self, ledger: &Principal, who: &Principal, before_ns: u64) -> Result<Vec<GasHold>, String> {
            BOOK.stale_holds(ledger, who, before_ns)
        }
        fn settle(&self, tx_hash: &str, gas_used: u128, effective_gas_price: u128) -> Result<Option<GasCharge>, String> {
            BOOK.settle_tx(tx_hash, gas_used, effective_gas_price)
        }
    }

    /// The signer the tests run.
    pub const S: Signer = Signer::new(&TestHost, &TestPayer, &TestOwner);
}
