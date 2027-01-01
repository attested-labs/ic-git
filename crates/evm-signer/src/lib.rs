//! An EVM signer for an Internet Computer canister (ic-git ROADMAP, Track
//! A; docs/EVM_GAS.md): what a canister needs to send Ethereum transactions
//! of its own and for others, from an account whose key it alone holds.
//!
//! - [`tx`]: Ethereum's encodings, as far as an EIP-1559 transaction
//!   needs them. Pure.
//! - [`signer`]: the [`Signer`] -- its config, the threshold-ECDSA EOA, the
//!   nonce kept across sends, the send lock, fee and balance reads and the
//!   broadcast through the EVM RPC canister, the deploy log, the registry
//!   writes, and the receipts that settle what a payer's gas balance held.
//! - [`float`]: what the EOA holds to pay gas up front, and what a
//!   transaction costs, measured on the transactions it paid for itself.
//! - [`rpc_common`]: the wire shapes the EVM RPC and SOL RPC canisters
//!   share.
//!
//! The canister keeps the signer's state wherever it keeps state
//! ([`Host`], the same store ic_custody's book uses), charges a tenant's
//! transactions through ic_custody's [`ic_custody::gas::GasPayer`], and
//! decides the float's sizes and the turns of its own sends ([`Owner`]).

pub mod float;
pub mod host;
pub mod rpc_common;
pub mod signer;
pub mod tx;

pub use float::{float_covers, BalanceRead, GasFloat, FALLBACK_TX_GAS};
pub use host::{FloatTxs, Host, Owner};
pub use signer::*;
pub use tx::{checksum_address, create_address, create_gas_floor, eoa_of_pubkey, keccak256, Tx};
