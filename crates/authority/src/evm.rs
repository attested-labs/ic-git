//! Track A: EVM contract deployment (see ../../../ROADMAP.md, phases E0/E1),
//! through the EVM signer (crates/evm-signer, `ic_evm_signer`) as the
//! authority holds it: its state under the META keys it has always had
//! (`crate::Meta`), a tenant's gas charged to the gas balances
//! (`gas::Payer`), and the float's sizes and the turns of ic-git's own
//! records decided here (`Owner`). The functions below are the signer's,
//! under the names the rest of the crate and the canisters call.

use candid::Principal;
use ic_evm_signer::{FloatTxs, Signer};

pub use ic_evm_signer::{
    checksum_address, create_address, eoa_of_pubkey, keccak256, send_in_flight, BalanceRead, EvmConfig, EvmDeployRecord,
    FeeBounds, FeeFallback, GasFloat, ReceiptSummary, SendError, SendLock, Turn, Tx, TxOutcome, MAX_DEPLOY_GAS, MAX_INITCODE,
    RECEIPT_REVERTED, RECEIPT_SUCCESS, RECEIPT_UNKNOWN, REGISTRY_SET_GAS,
};

/// What ic-git decides for its signer: the float's sizes are the tenancy
/// pricing's, and a record of ic-git's own that waits for the send lock
/// goes before any other send (own_records).
pub struct Owner;

impl ic_evm_signer::Owner for Owner {
    fn float_txs(&self) -> FloatTxs {
        let p = crate::tenancy::pricing();
        FloatTxs { target: p.float_target_txs, floor: p.float_floor_txs, margin: p.float_margin_txs }
    }

    fn reserved_waiting(&self) -> bool {
        crate::own_records::waiting()
    }

    fn lock_released(&self) {
        crate::own_records::lock_released()
    }
}

/// ic-git's EVM signer.
pub const SIGNER: Signer = Signer::new(&crate::Meta, &crate::gas::Payer, &Owner);

pub fn set_fee_fallback(fallback: Option<FeeFallback>) -> Result<(), String> {
    SIGNER.set_fee_fallback(fallback)
}

pub fn set_fee_bounds(bounds: Option<FeeBounds>) -> Result<(), String> {
    SIGNER.set_fee_bounds(bounds)
}

pub fn set_config(evm_rpc: String, key_name: String, chain_id: u64, rpc_urls: Vec<String>) -> Result<(), String> {
    SIGNER.set_config(evm_rpc, key_name, chain_id, rpc_urls)
}

pub fn get_config() -> Option<EvmConfig> {
    SIGNER.get_config()
}

pub async fn address() -> Result<String, String> {
    SIGNER.address().await
}

pub fn next_nonce() -> Option<u64> {
    SIGNER.next_nonce()
}

/// The operators' recovery for a transaction accepted and then dropped
/// from every mempool: the next send uses the confirmed count, and a send
/// of the git canister's record never seen to land may go out again
/// (own_records).
pub fn reset_next_nonce() {
    SIGNER.reset_next_nonce();
    crate::own_records::nonce_reset();
}

pub async fn send_value(to: String, value_wei: String) -> Result<TxOutcome, String> {
    SIGNER.send_value(to, value_wei).await
}

pub fn history_of(repo: &str) -> Vec<EvmDeployRecord> {
    SIGNER.history_of(repo)
}

pub fn history(repo: Option<&str>) -> Vec<EvmDeployRecord> {
    SIGNER.history(repo)
}

pub fn latest_deploy(repo: &str, commit: &str) -> Option<EvmDeployRecord> {
    SIGNER.latest_deploy(repo, commit)
}

pub fn require_deploy_target(gas_limit: u64) -> Result<(), String> {
    SIGNER.require_deploy_target(gas_limit)
}

pub async fn deploy_bytecode(
    repo: String,
    bytecode: Vec<u8>,
    gas_limit: u64,
    commit: String,
    payer: Option<Principal>,
) -> Result<TxOutcome, SendError> {
    SIGNER.deploy_bytecode(repo, bytecode, gas_limit, commit, payer).await
}

pub fn set_registry(address: String) -> Result<(), String> {
    SIGNER.set_registry(address)
}

pub fn get_registry() -> Option<String> {
    SIGNER.get_registry()
}

pub async fn registry_publish_record(
    record_key: &str,
    commit: &[u8; 20],
    bundle: &[u8; 32],
    payer: Option<Principal>,
    turn: Turn,
) -> Result<TxOutcome, SendError> {
    SIGNER.registry_publish_record(record_key, commit, bundle, payer, turn).await
}

pub fn resume_gas_holds() -> Result<(), String> {
    SIGNER.resume_gas_holds()
}

pub fn require_publish_target() -> Result<(), String> {
    SIGNER.require_publish_target()
}

pub async fn receipt(tx_hash: String) -> Result<Option<ReceiptSummary>, String> {
    SIGNER.receipt(tx_hash).await
}

pub fn gas_float() -> Result<GasFloat, String> {
    SIGNER.gas_float()
}

pub async fn gas_float_refresh() -> Result<GasFloat, String> {
    SIGNER.gas_float_refresh().await
}

pub async fn read_float(cfg: &EvmConfig) -> Result<BalanceRead, String> {
    SIGNER.read_float(cfg).await
}

pub fn float_view(chain_id: u64, max_fee: u128) -> Result<GasFloat, String> {
    SIGNER.float_view(chain_id, max_fee)
}
