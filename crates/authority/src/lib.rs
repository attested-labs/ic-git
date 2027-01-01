//! ic-git's authority (docs/CANISTER_SPLIT.md, phase 2 step 4): tenancy,
//! ballots and governance, accounts and payments, names, the EVM and
//! Solana signers, the deploy queue and provenance publishing.
//!
//! It reaches the git side only through `to_git` (the GitSide interface),
//! so it cannot depend on git state any other way: production builds of
//! this crate do not link the git side at all. What the git side tells it
//! arrives through `for_git` (the AuthoritySide interface).

pub mod api_authority;
pub mod apps;
pub mod configs;
pub mod consent;
pub mod deploy;
pub mod dns_proof;
pub mod evm;
// The testing feature swaps the governor poll for a stub, which leaves the
// real poll's types unused in those builds only.
#[cfg_attr(all(feature = "testing", not(test)), allow(dead_code))]
pub mod feed;
#[cfg(feature = "bench")]
pub mod fleet;
pub mod for_git;
pub mod funding;
pub mod gas;
pub mod icp;
pub mod ingress;
pub mod ledger;
pub mod mirrors;
pub mod moved;
pub mod names;
pub mod own_records;
pub mod peer;
pub mod provenance;
pub mod records;
pub mod refill;
// The wire shapes the EVM and SOL RPC canisters share (sol.rs reads them
// here), from the EVM signer's crate.
pub use ic_evm_signer::rpc_common;
pub mod site_hosts;
pub mod sol;
pub mod tenancy;
pub mod to_git;

// The shared crates, at the paths every module already names (crate::kv, ...).
use ic_git_common::httpjson::git_response;
use ic_git_common::{clock, httpjson, kv, memory, turn};
use ic_git_compiler::{compile, lang};

/// The META map and the clock, as ic_custody keeps a journal's state and
/// the gas balances: under their keys, as the JSON kv.rs writes, so each
/// reads and writes exactly what the module that kept it itself did.
pub struct Meta;

impl ic_custody::Host for Meta {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        kv::get_bytes(key)
    }

    fn set(&self, key: &str, bytes: Vec<u8>) {
        kv::set_bytes(key, bytes)
    }

    fn remove(&self, key: &str) {
        kv::remove(key)
    }

    fn keys_with_prefix(&self, prefix: &str) -> Vec<String> {
        kv::keys_with_prefix(prefix)
    }

    fn now_ns(&self) -> u64 {
        clock::now_ns()
    }
}

// The git side, for this crate's tests only.
#[cfg(test)]
use ic_git_git::{gitproof, jobs, mirror, store};
