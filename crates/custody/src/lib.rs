//! Custody of ledger funds for an Internet Computer canister: what a
//! canister needs to take a ledger's asset in, hold it for others, and
//! send it out, without losing a transfer whose reply never came back and
//! without making one twice.
//!
//! - [`icrc`], [`cycles_ledger`], [`cmc`]: the interfaces of the ledgers
//!   and the cycles minting canister, mirrored by hand, once.
//! - [`outcome`]: what a ledger's reply says about a transfer -- it
//!   happened, it was refused and nothing moved, its outcome is unknown,
//!   or it is too old to tell.
//! - [`journal`]: transfers in flight, kept durably under the id that is
//!   also each transfer's `created_at_time`, so a replay is deduplicated by
//!   the ledger and an unknown outcome is settled by asking again.
//! - [`gas`]: balances of an EVM chain's asset held for principals to pay
//!   for their transactions' gas, the hold each transaction takes until
//!   its receipt settles it, and the seam ([`gas::GasPayer`]) through which
//!   the signer of those transactions charges them.
//!
//! The crate makes no calls and holds no state of its own: the canister
//! makes the calls, and keeps the journal's and the balances' state
//! wherever it keeps state ([`Host`]). Everything here runs, and is tested,
//! off-chain.

pub mod cmc;
pub mod cycles_ledger;
pub mod gas;
pub mod host;
pub mod icrc;
pub mod journal;
pub mod outcome;

pub use host::Host;
pub use journal::{Attempt, Entry, Id, Journal, Keys, Refusal, Resolution};
pub use outcome::Moved;
