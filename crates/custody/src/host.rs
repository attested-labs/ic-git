//! Where a journal or a book of gas balances keeps its state, and what time
//! it is: the canister's. The EVM signer (ic-evm-signer) keeps its state
//! in the same host.
//!
//! Each is a few JSON values under keys the canister names. Keeping them in
//! the canister's own key-value store, under keys it already uses, means a
//! canister that adopts this crate changes nothing in its stable memory,
//! and an upgrade to it needs no migration.

use serde::de::DeserializeOwned;
use serde::Serialize;

/// The canister's key-value store and clock.
pub trait Host {
    /// The bytes under `key`, if any.
    fn get(&self, key: &str) -> Option<Vec<u8>>;
    /// Store `bytes` under `key`, replacing what was there.
    fn set(&self, key: &str, bytes: Vec<u8>);
    /// Drop `key`, if it is there.
    fn remove(&self, key: &str);
    /// Every key that starts with `prefix`, in order.
    fn keys_with_prefix(&self, prefix: &str) -> Vec<String>;
    /// Nanoseconds since the epoch: the IC's time, or a test's.
    fn now_ns(&self) -> u64;
}

/// A JSON value under `key`: `None` if nothing is stored there, and a
/// refusal that names the key if what is stored does not decode. Until
/// 2026-12 a value that did not decode read as absent (audit 2026-12-21, a
/// low), so a list of holds or of transfers in flight that could not be
/// read was taken for an empty one, and the next write put that empty list
/// over it: money held or on its way was forgotten without a word. Whoever
/// reads refuses now, and writes nothing over what it could not read.
pub(crate) fn get_json<T: DeserializeOwned>(host: &dyn Host, key: &str) -> Result<Option<T>, String> {
    match host.get(key) {
        None => Ok(None),
        Some(b) => serde_json::from_slice(&b).map(Some).map_err(|e| undecodable(key, &e.to_string())),
    }
}

/// The refusal for a stored value that does not decode.
fn undecodable(key: &str, why: &str) -> String {
    format!(
        "the value stored under \"{key}\" does not decode ({why}); it is left as it is, and what reads it is \
         refused until an operator has put it right"
    )
}

/// The value under `key`, or `T`'s empty one if nothing is stored there.
pub(crate) fn get_json_or_default<T: DeserializeOwned + Default>(host: &dyn Host, key: &str) -> Result<T, String> {
    Ok(get_json(host, key)?.unwrap_or_default())
}

/// Store `value` as JSON under `key`. A value that does not encode is not
/// stored.
pub(crate) fn set_json<T: Serialize>(host: &dyn Host, key: &str, value: &T) {
    if let Ok(bytes) = serde_json::to_vec(value) {
        host.set(key, bytes);
    }
}

/// A host for tests: a map and a clock on the heap of the test's thread.
#[cfg(test)]
pub(crate) mod testing {
    use super::Host;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    thread_local! {
        static MAP: RefCell<BTreeMap<String, Vec<u8>>> = const { RefCell::new(BTreeMap::new()) };
        static NOW: Cell<u64> = const { Cell::new(1_000) };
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

    pub fn set_now(ns: u64) {
        NOW.with(|n| n.set(ns));
    }
}
