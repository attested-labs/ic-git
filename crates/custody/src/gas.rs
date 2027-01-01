//! Gas balances: what principals hold of an EVM chain's asset on the IC
//! side -- ckETH for Ethereum, ckSepoliaETH for Sepolia -- to pay for the
//! gas of the transactions a canister signs and sends for them, and what
//! each transaction holds of a balance until its receipt settles it.
//!
//! - **Reserve before signing** ([`Book::reserve`]): `gas_limit * max_fee`,
//!   with the markup on it, moves from what is available into what is
//!   reserved, or the send is refused. The hold is stored at once, before
//!   the canister's next await, so an upgrade between the reserve and the
//!   broadcast leaves it on record rather than reserved and forgotten.
//! - **Settle on the receipt** ([`Book::settle_tx`]): the receipt's
//!   `gas_used * effective_gas_price` and the markup on it are charged,
//!   never more than the hold, and the rest is available again. A reverted
//!   transaction used gas and is charged for it.
//! - **Release what never went out** ([`Book::release`]): a hold whose
//!   transaction no provider can hold goes back whole.
//! - **Settle what landed unread** ([`Book::settle_hold`]): a transaction
//!   mined with a receipt no read can bring back (its logs are more than
//!   a reply may hold) is settled by the hold's id at what the chain shows
//!   it cost, as its receipt would have settled it.
//! - **Per ledger.** A balance is kept per ledger, so a change of the ledger
//!   gas is held on leaves what was held on the old one where it is, and
//!   never relabels it.
//! - **Amounts are the ledger's base units.** ckETH has 18 decimals, so a
//!   unit is one wei of the chain's own token: the same number a receipt
//!   gives as `gas_used * effective_gas_price`.
//!
//! What signs the transactions charges them through [`GasPayer`], which the
//! canister implements over its [`Book`] and its own pricing.
//!
//! As with the journal, the state is JSON under keys the canister names
//! ([`Keys`]), in its own store ([`Host`]). A stored value that does not
//! decode is never read as an empty one: what reads it is refused with an
//! error that names its key, and writes nothing over it (until 2026-12 it
//! read as no holds, or an empty balance, and the next write forgot what
//! was there). So every read here can refuse, and what changes more than
//! one value reads them all before it writes any.

use crate::host::{get_json, get_json_or_default, set_json, Host};
use candid::{CandidType, Nat, Principal};
use serde::{Deserialize, Serialize};

/// The ckETH ledger on mainnet (fee 2,000,000,000,000 wei).
pub const CKETH_LEDGER: &str = "ss2fx-dyaaa-aaaar-qacoq-cai";
/// The ckSepoliaETH ledger on mainnet (fee 10,000,000,000 wei).
pub const CKSEPOLIAETH_LEDGER: &str = "apia6-jaaaa-aaaar-qabma-cai";

/// The ck ledger of an EVM chain, by its chain id.
pub fn default_ledger(chain_id: u64) -> Option<Principal> {
    match chain_id {
        1 => Principal::from_text(CKETH_LEDGER).ok(),
        11_155_111 => Principal::from_text(CKSEPOLIAETH_LEDGER).ok(),
        _ => None,
    }
}

/// What a person reads an amount on `ledger` as: in ETH for the known ck
/// ledgers, which have 18 decimals, else in the ledger's base units.
pub fn amount_text(ledger: &Principal, amount: u128) -> String {
    let symbol = match ledger.to_text().as_str() {
        CKETH_LEDGER => "ckETH",
        CKSEPOLIAETH_LEDGER => "ckSepoliaETH",
        _ => return format!("{amount} units of the gas ledger {ledger}"),
    };
    const ONE: u128 = 1_000_000_000_000_000_000;
    let frac = format!("{:018}", amount % ONE);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        format!("{} {symbol}", amount / ONE)
    } else {
        format!("{}.{frac} {symbol}", amount / ONE)
    }
}

// --- balances ----------------------------------------------------------------------

/// One principal's gas balance on one ledger.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct GasAccount {
    /// The ledger this balance is held on.
    #[serde(default = "anonymous")]
    pub ledger: Principal,
    /// What may be spent or withdrawn, in the ledger's base units.
    pub available: u128,
    /// Lifetime totals, for the console.
    pub deposited: u128,
    pub withdrawn: u128,
    pub created_ns: u64,
    /// Held for transactions sent and not yet settled.
    #[serde(default)]
    pub reserved: u128,
    /// What settled transactions cost on the chain, and the markup on it.
    #[serde(default)]
    pub spent: u128,
    #[serde(default)]
    pub markup: u128,
    /// What has come back to it out of the markup's surplus.
    #[serde(default)]
    pub credited: u128,
}

impl Default for GasAccount {
    fn default() -> Self {
        GasAccount { ledger: anonymous(), available: 0, deposited: 0, withdrawn: 0, created_ns: 0, reserved: 0, spent: 0, markup: 0, credited: 0 }
    }
}

fn anonymous() -> Principal {
    Principal::anonymous()
}

// --- holds and charges ---------------------------------------------------------------

/// What a transaction holds of its payer's balance until it is settled.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct GasHold {
    pub id: u64,
    pub who: Principal,
    pub ledger: Principal,
    /// `gas_limit * max_fee`, with the markup on it.
    pub amount: u128,
    /// The markup in force when it was reserved, which its settlement uses.
    pub markup_bps: u32,
    /// Set once the transaction is signed, before it is broadcast.
    pub tx_hash: Option<String>,
    pub at_ns: u64,
    /// What it was signed as; set with `tx_hash`.
    #[serde(default)]
    pub signed: Option<SignedTx>,
}

/// What a hold's transaction was signed as. Whether it can still be mined
/// is a question about this chain, this address and this nonce, which the
/// signer answers from the chain ([`GasPayer::stale_holds`]).
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SignedTx {
    pub chain_id: u64,
    pub from: String,
    pub nonce: u64,
}

/// One settled transaction, as its payer's account keeps it.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct GasCharge {
    pub tx_hash: String,
    pub gas_used: u128,
    pub effective_gas_price: u128,
    /// `gas_used * effective_gas_price`, and the markup on it: their sum is
    /// what the balance paid.
    pub cost: u128,
    pub markup: u128,
    pub at_ns: u64,
}

/// What every payer's settled transactions on one ledger came to: what
/// the signer spent for them, and what the markup collected toward
/// refilling it.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct GasTotals {
    pub spent: u128,
    pub markup: u128,
    /// What refilling the signer's account has cost: ledger fees, the
    /// minter's gas, and any part of a failed refill not given back. The
    /// markup is there to pay for it.
    #[serde(default)]
    pub refill_costs: u128,
    /// What has been credited back to balances out of the markup's surplus.
    #[serde(default)]
    pub credited: u128,
}

impl GasTotals {
    /// What the markup collected and neither refills cost nor was credited.
    pub fn surplus(&self) -> u128 {
        self.markup.saturating_sub(self.refill_costs).saturating_sub(self.credited)
    }
}

/// The markup on `cost` at `bps` basis points, rounded up: it errs high,
/// as an overcharge is the cheap one to put right.
pub fn markup_of(cost: u128, bps: u32) -> u128 {
    let m = cost.saturating_mul(bps as u128);
    m / 10_000 + u128::from(!m.is_multiple_of(10_000))
}

/// What [`Book::reserve`] holds for a transaction of `gas_limit` gas at
/// `max_fee` wei a unit: the most it may cost, with a markup of
/// `markup_bps` on it.
pub fn hold_amount(gas_limit: u64, max_fee: u128, markup_bps: u32) -> u128 {
    let cost = (gas_limit as u128).saturating_mul(max_fee);
    cost.saturating_add(markup_of(cost, markup_bps))
}

/// `a * b / c`, exactly, rounded down; `c` is not 0.
fn mul_div(a: u128, b: u128, c: u128) -> u128 {
    let n = Nat::from(a) * Nat::from(b) / Nat::from(c);
    u128::try_from(n.0).unwrap_or(u128::MAX)
}

/// Shares of `amount` in proportion to `weights`, rounded down, so they
/// never sum to more than `amount`.
fn pro_rata(amount: u128, weights: &[u128]) -> Vec<u128> {
    let total = weights.iter().fold(0u128, |s, w| s.saturating_add(*w));
    if total == 0 {
        return vec![0; weights.len()];
    }
    weights.iter().map(|w| mul_div(amount, *w, total)).collect()
}

// --- the book --------------------------------------------------------------------------

/// The keys a book's state is stored under, in its host.
pub struct Keys {
    /// Each balance, under this prefix, then `<ledger>:<principal>`.
    pub account: &'static str,
    /// Each balance's newest settled charges, under this prefix, then
    /// `<ledger>:<principal>`.
    pub charges: &'static str,
    /// Each ledger's totals, under this prefix, then `<ledger>`.
    pub totals: &'static str,
    /// The open holds.
    pub holds: &'static str,
    /// The last hold id given out.
    pub last_hold: &'static str,
}

/// The gas balances of every principal on every ledger, the holds on them,
/// and what settled transactions charged them.
pub struct Book {
    host: &'static dyn Host,
    keys: Keys,
    charges_keep: usize,
}

impl Book {
    /// A book kept in `host` under `keys`, each balance remembering its
    /// newest `charges_keep` charges.
    pub const fn new(host: &'static dyn Host, keys: Keys, charges_keep: usize) -> Self {
        Book { host, keys, charges_keep }
    }

    fn account_key(&self, ledger: &Principal, who: &Principal) -> String {
        format!("{}{}:{}", self.keys.account, ledger.to_text(), who.to_text())
    }

    fn charges_key(&self, ledger: &Principal, who: &Principal) -> String {
        format!("{}{}:{}", self.keys.charges, ledger.to_text(), who.to_text())
    }

    fn totals_key(&self, ledger: &Principal) -> String {
        format!("{}{}", self.keys.totals, ledger.to_text())
    }

    /// `who`'s balance on `ledger`; an empty one if they never held any. A
    /// stored balance that does not decode is a refusal, never an empty one:
    /// the next write would put the empty one over it.
    pub fn account(&self, ledger: &Principal, who: &Principal) -> Result<GasAccount, String> {
        let mut a: GasAccount = get_json_or_default(self.host, &self.account_key(ledger, who))?;
        a.ledger = *ledger;
        Ok(a)
    }

    /// Every balance held on `ledger`, by principal.
    pub fn accounts(&self, ledger: &Principal) -> Result<Vec<(Principal, GasAccount)>, String> {
        let prefix = format!("{}{}:", self.keys.account, ledger.to_text());
        self.host
            .keys_with_prefix(&prefix)
            .into_iter()
            .filter_map(|k| Principal::from_text(&k[prefix.len()..]).ok())
            .map(|who| Ok((who, self.account(ledger, &who)?)))
            .collect()
    }

    fn save(&self, ledger: &Principal, who: &Principal, a: &GasAccount) {
        set_json(self.host, &self.account_key(ledger, who), a);
    }

    /// Add `amount` to `who`'s balance on `ledger`, as deposited.
    pub fn credit(&self, ledger: &Principal, who: &Principal, amount: u128) -> Result<GasAccount, String> {
        let mut a = self.account(ledger, who)?;
        if a.created_ns == 0 {
            a.created_ns = self.host.now_ns();
        }
        a.available = a.available.saturating_add(amount);
        a.deposited = a.deposited.saturating_add(amount);
        self.save(ledger, who, &a);
        Ok(a)
    }

    /// Does `who`'s balance on `ledger` cover `amount`? The refusal if not.
    pub fn covers(&self, ledger: &Principal, who: &Principal, amount: u128) -> Result<(), String> {
        let available = self.account(ledger, who)?.available;
        if available < amount {
            return Err(format!(
                "the gas balance holds {}, less than the {} asked for",
                amount_text(ledger, available),
                amount_text(ledger, amount)
            ));
        }
        Ok(())
    }

    /// Take `amount` out for a withdrawal, before anything is sent.
    pub fn debit_for_withdrawal(&self, ledger: &Principal, who: &Principal, amount: u128) -> Result<(), String> {
        self.covers(ledger, who, amount)?;
        let mut a = self.account(ledger, who)?;
        a.available -= amount;
        a.withdrawn = a.withdrawn.saturating_add(amount);
        self.save(ledger, who, &a);
        Ok(())
    }

    /// Give back a withdrawal the ledger refused: nothing left.
    pub fn undo_withdrawal(&self, ledger: &Principal, who: &Principal, amount: u128) -> Result<(), String> {
        let mut a = self.account(ledger, who)?;
        a.available = a.available.saturating_add(amount);
        a.withdrawn = a.withdrawn.saturating_sub(amount);
        self.save(ledger, who, &a);
        Ok(())
    }

    /// Every open hold; none if none was ever stored. A stored list that
    /// does not decode is a refusal: read as empty it would give up every
    /// hold on it, and the next reserve would write a list without them.
    pub fn holds(&self) -> Result<Vec<GasHold>, String> {
        get_json_or_default(self.host, self.keys.holds)
    }

    fn save_holds(&self, all: &[GasHold]) {
        set_json(self.host, self.keys.holds, &all);
    }

    /// What all open holds on `ledger` come to.
    pub fn held(&self, ledger: &Principal) -> Result<u128, String> {
        Ok(self.holds()?.iter().filter(|h| h.ledger == *ledger).fold(0u128, |s, h| s.saturating_add(h.amount)))
    }

    /// Reserve what a transaction of `gas_limit` gas at `max_fee` wei a unit
    /// may cost `who` on `ledger`, with a markup of `markup_bps` on it, which
    /// its settlement uses too. Stored before it returns. Everything it
    /// changes is read before anything is written, so a refusal leaves the
    /// balance as it was.
    pub fn reserve(&self, who: &Principal, ledger: Principal, gas_limit: u64, max_fee: u128, markup_bps: u32) -> Result<GasHold, String> {
        let amount = hold_amount(gas_limit, max_fee, markup_bps);
        let mut a = self.account(&ledger, who)?;
        let mut all = self.holds()?;
        let last = get_json::<u64>(self.host, self.keys.last_hold)?.unwrap_or(0);
        if a.available < amount {
            return Err(format!(
                "the gas balance holds {}, less than the {} this transaction may cost ({gas_limit} gas \
                 at {max_fee} wei, with a {markup_bps} basis point markup)",
                amount_text(&ledger, a.available),
                amount_text(&ledger, amount)
            ));
        }
        a.available -= amount;
        a.reserved = a.reserved.saturating_add(amount);
        self.save(&ledger, who, &a);
        let now = self.host.now_ns();
        let id = now.max(last.saturating_add(1));
        set_json(self.host, self.keys.last_hold, &id);
        let hold = GasHold { id, who: *who, ledger, amount, markup_bps, tx_hash: None, at_ns: now, signed: None };
        all.push(hold.clone());
        self.save_holds(&all);
        Ok(hold)
    }

    /// The holds on `ledger` whose transaction is signed and named, made
    /// before `before_ns`. `who`'s come first, then the oldest.
    pub fn stale_holds(&self, ledger: &Principal, who: &Principal, before_ns: u64) -> Result<Vec<GasHold>, String> {
        let mut out: Vec<GasHold> = self
            .holds()?
            .into_iter()
            .filter(|h| h.ledger == *ledger && h.tx_hash.is_some() && h.signed.is_some() && h.at_ns < before_ns)
            .collect();
        out.sort_by_key(|h| (h.who != *who, h.at_ns));
        Ok(out)
    }

    /// Name the signed transaction a hold is for, and what it was signed as,
    /// before it is broadcast, so its receipt can find the hold.
    pub fn attach(&self, hold_id: u64, tx_hash: &str, signed: SignedTx) -> Result<(), String> {
        let mut all = self.holds()?;
        if let Some(h) = all.iter_mut().find(|h| h.id == hold_id) {
            h.tx_hash = Some(tx_hash.to_ascii_lowercase());
            h.signed = Some(signed);
            self.save_holds(&all);
        }
        Ok(())
    }

    /// Give hold `hold_id` back whole, for a transaction no provider holds;
    /// the hold, if there was one. The balance is read before the hold is
    /// taken: one that cannot be read leaves the hold where it is.
    pub fn release(&self, hold_id: u64) -> Result<Option<GasHold>, String> {
        let mut all = self.holds()?;
        let Some(i) = all.iter().position(|h| h.id == hold_id) else {
            return Ok(None);
        };
        let mut a = self.account(&all[i].ledger, &all[i].who)?;
        let h = all.remove(i);
        self.save_holds(&all);
        a.reserved = a.reserved.saturating_sub(h.amount);
        a.available = a.available.saturating_add(h.amount);
        self.save(&h.ledger, &h.who, &a);
        Ok(Some(h))
    }

    /// Settle the transaction `tx_hash` on its receipt, if it holds any
    /// balance: charge what it cost and the markup, never more than its
    /// hold, and give the rest back. Once: a second receipt finds no hold.
    pub fn settle_tx(&self, tx_hash: &str, gas_used: u128, effective_gas_price: u128) -> Result<Option<GasCharge>, String> {
        let tx = tx_hash.to_ascii_lowercase();
        let all = self.holds()?;
        match all.iter().position(|h| h.tx_hash.as_deref() == Some(tx.as_str())) {
            Some(i) => self.charge(all, i, tx, gas_used, effective_gas_price).map(Some),
            None => Ok(None),
        }
    }

    /// Settle hold `hold_id` at what its transaction cost on the chain,
    /// `gas_used` at `effective_gas_price`, for one whose receipt cannot be
    /// read: charged as [`Book::settle_tx`] charges a receipt, never more
    /// than the hold, the rest given back. Once, and only for a hold whose
    /// transaction was signed: one that names none was never broadcast.
    pub fn settle_hold(&self, hold_id: u64, gas_used: u128, effective_gas_price: u128) -> Result<GasCharge, String> {
        let all = self.holds()?;
        let i = all.iter().position(|h| h.id == hold_id).ok_or_else(|| format!("no gas hold {hold_id}"))?;
        let Some(tx) = all[i].tx_hash.clone() else {
            return Err(format!(
                "gas hold {hold_id} names no transaction: nothing was signed for it, so nothing landed to settle; release it instead"
            ));
        };
        self.charge(all, i, tx, gas_used, effective_gas_price)
    }

    /// Charge hold `i` of the open holds `all` for its transaction `tx`,
    /// and take it off them. The balance, the totals and the charges it
    /// adds to are read before the hold is taken: if one of them cannot be
    /// read, the hold stays, and is settled once it can.
    fn charge(&self, mut all: Vec<GasHold>, i: usize, tx: String, gas_used: u128, effective_gas_price: u128) -> Result<GasCharge, String> {
        let (ledger, who) = (all[i].ledger, all[i].who);
        let mut a = self.account(&ledger, &who)?;
        let mut t = self.totals(&ledger)?;
        let key = self.charges_key(&ledger, &who);
        let mut list: Vec<GasCharge> = get_json_or_default(self.host, &key)?;
        let h = all.remove(i);
        self.save_holds(&all);
        let cost = gas_used.saturating_mul(effective_gas_price).min(h.amount);
        let markup = markup_of(cost, h.markup_bps).min(h.amount - cost);
        a.reserved = a.reserved.saturating_sub(h.amount);
        a.available = a.available.saturating_add(h.amount - cost - markup);
        a.spent = a.spent.saturating_add(cost);
        a.markup = a.markup.saturating_add(markup);
        self.save(&h.ledger, &h.who, &a);
        t.spent = t.spent.saturating_add(cost);
        t.markup = t.markup.saturating_add(markup);
        self.save_totals(&h.ledger, &t);
        let charge = GasCharge { tx_hash: tx, gas_used, effective_gas_price, cost, markup, at_ns: self.host.now_ns() };
        list.push(charge.clone());
        if list.len() > self.charges_keep {
            let drop = list.len() - self.charges_keep;
            list.drain(0..drop);
        }
        set_json(self.host, &key, &list);
        Ok(charge)
    }

    /// What every payer's settled transactions on `ledger` came to.
    pub fn totals(&self, ledger: &Principal) -> Result<GasTotals, String> {
        get_json_or_default(self.host, &self.totals_key(ledger))
    }

    pub fn save_totals(&self, ledger: &Principal, t: &GasTotals) {
        set_json(self.host, &self.totals_key(ledger), t);
    }

    /// `who`'s most recent settled charges on `ledger`, newest last.
    pub fn charges(&self, ledger: &Principal, who: &Principal) -> Result<Vec<GasCharge>, String> {
        get_json_or_default(self.host, &self.charges_key(ledger, who))
    }

    /// Credit the markup's surplus on `ledger` back to the balances it came
    /// from, in proportion to the markup each has paid and not had back
    /// (`markup - credited`), and to none more than that. By all the markup
    /// ever paid (until 2026-12) a balance already made whole was credited
    /// again out of what later payers paid. One credited more than it paid
    /// under that rule keeps it and gets nothing until it has paid more.
    /// Shares round down and what is left over stays in the surplus. An
    /// entry in the book: no ledger transfer, no fee. Returns what was
    /// credited. The canister asks first whether every cost the markup pays
    /// for is booked. Every balance is read before any is written, so one
    /// that cannot be read credits none.
    pub fn credit_surplus(&self, ledger: &Principal) -> Result<u128, String> {
        let mut t = self.totals(ledger)?;
        let surplus = t.surplus();
        let accounts = self.accounts(ledger)?;
        let unreturned: Vec<u128> = accounts.iter().map(|(_, a)| a.markup.saturating_sub(a.credited)).collect();
        let shares = pro_rata(surplus, &unreturned);
        let mut given = 0u128;
        for (((who, mut a), share), most) in accounts.into_iter().zip(shares).zip(unreturned) {
            // The shares are within what each is still out while the totals
            // are the sum of the balances; the bound holds if they are not.
            let share = share.min(most);
            if share > 0 {
                a.available = a.available.saturating_add(share);
                a.credited = a.credited.saturating_add(share);
                self.save(ledger, &who, &a);
                given = given.saturating_add(share);
            }
        }
        t.credited = t.credited.saturating_add(given);
        self.save_totals(ledger, &t);
        Ok(given)
    }
}

// --- the seam to the signer ------------------------------------------------------------

/// What the signer of EVM transactions asks of whoever pays their gas: a
/// hold on the payer's balance before the signature, named with the
/// transaction once signed, settled by its receipt, and given back when no
/// provider can hold the transaction. The signer keeps its own float (the
/// signing account's balance on the chain) and decides from the chain
/// which holds can still be mined; the payer keeps the balances and their
/// pricing. Each answer that reads the payer's stored state is an error
/// when that state cannot be read, and never an empty answer in its place.
pub trait GasPayer {
    /// The ledger that holds the gas of a transaction on `chain_id`. A send
    /// asks it with the chain config it signs with, before any await.
    fn ledger_for_chain(&self, chain_id: u64) -> Result<Principal, String>;
    /// What [`GasPayer::reserve`] would hold for a transaction of
    /// `gas_limit` gas at `max_fee` wei a unit.
    fn hold_amount(&self, gas_limit: u64, max_fee: u128) -> u128;
    /// What `who` may spend on `ledger`.
    fn available(&self, ledger: &Principal, who: &Principal) -> Result<u128, String>;
    /// What all open holds on `ledger` come to.
    fn held(&self, ledger: &Principal) -> Result<u128, String>;
    /// Hold the most the transaction may cost `who`, or refuse; stored
    /// before it returns.
    fn reserve(&self, who: &Principal, ledger: Principal, gas_limit: u64, max_fee: u128) -> Result<GasHold, String>;
    /// Name the hold's transaction, before it is broadcast.
    fn attach(&self, hold_id: u64, tx_hash: &str, signed: SignedTx) -> Result<(), String>;
    /// Give the hold back whole: no provider holds its transaction.
    fn release(&self, hold_id: u64) -> Result<(), String>;
    /// Every open hold, for a signer starting again after an upgrade.
    fn holds(&self) -> Result<Vec<GasHold>, String>;
    /// The signed holds on `ledger` made before `before_ns`, `who`'s first,
    /// then the oldest: those whose receipts were not found in time.
    fn stale_holds(&self, ledger: &Principal, who: &Principal, before_ns: u64) -> Result<Vec<GasHold>, String>;
    /// Settle the transaction `tx_hash` on its receipt, if it holds any
    /// balance; once.
    fn settle(&self, tx_hash: &str, gas_used: u128, effective_gas_price: u128) -> Result<Option<GasCharge>, String>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::testing::{set_now, TestHost};

    const BOOK: Book = Book::new(
        &TestHost,
        Keys { account: "gas:account:", charges: "gas:charges:", totals: "gas:totals:", holds: "gas:holds", last_hold: "gas:last_hold" },
        2,
    );

    fn p(n: u8) -> Principal {
        Principal::from_slice(&[n; 8])
    }

    fn signed_as(nonce: u64) -> SignedTx {
        SignedTx { chain_id: 11_155_111, from: "0xE0A".into(), nonce }
    }

    /// The keys and JSON are the ones the canister kept before the book was
    /// a crate: a balance written then is read now, and the other way.
    #[test]
    fn a_balance_is_where_it_always_was() {
        let (l, who) = (p(1), p(2));
        let key = format!("gas:account:{}:{}", l.to_text(), who.to_text());
        TestHost.set(&key, br#"{"available":5,"deposited":5,"withdrawn":0,"created_ns":9}"#.to_vec());
        let a = BOOK.account(&l, &who).unwrap();
        assert_eq!((a.ledger, a.available, a.reserved, a.created_ns), (l, 5, 0, 9), "fields added later default");
        BOOK.credit(&l, &who, 1).unwrap();
        let back: serde_json::Value = serde_json::from_slice(&TestHost.get(&key).unwrap()).unwrap();
        assert_eq!(back["available"], 6);
        assert_eq!(BOOK.accounts(&l).unwrap(), vec![(who, BOOK.account(&l, &who).unwrap())]);
        assert!(BOOK.accounts(&p(3)).unwrap().is_empty(), "another ledger's");
        let bytes = candid::encode_one(&a).unwrap();
        assert_eq!(candid::decode_one::<GasAccount>(&bytes).unwrap(), a);
    }

    #[test]
    fn a_hold_is_reserved_named_and_settled_once() {
        let (l, who) = (p(4), p(5));
        set_now(7_000);
        BOOK.credit(&l, &who, 1_000_000).unwrap();
        assert!(BOOK.reserve(&who, l, 21_000, 100, 100).unwrap_err().contains("this transaction may cost"));
        let h = BOOK.reserve(&who, l, 1_000, 10, 100).unwrap();
        assert_eq!((h.amount, h.at_ns, h.id), (10_100, 7_000, 7_000));
        assert_eq!(BOOK.reserve(&who, l, 1, 1, 0).unwrap().id, 7_001, "ids never repeat in one instant");
        assert_eq!(BOOK.held(&l).unwrap(), 10_101);
        BOOK.attach(h.id, "0xAB", signed_as(1)).unwrap();
        let c = BOOK.settle_tx("0xab", 500, 10).unwrap().unwrap();
        assert_eq!((c.cost, c.markup), (5_000, 50));
        assert!(BOOK.settle_tx("0xab", 500, 10).unwrap().is_none(), "once");
        let a = BOOK.account(&l, &who).unwrap();
        assert_eq!((a.available, a.reserved, a.spent, a.markup), (1_000_000 - 5_050 - 1, 1, 5_000, 50));
        assert_eq!(BOOK.totals(&l).unwrap(), GasTotals { spent: 5_000, markup: 50, refill_costs: 0, credited: 0 });
        assert_eq!(BOOK.charges(&l, &who).unwrap(), vec![c]);
    }

    #[test]
    fn a_hold_whose_receipt_cannot_be_read_is_settled_by_its_id() {
        let (l, who) = (p(11), p(12));
        BOOK.credit(&l, &who, 1_000_000).unwrap();
        let h = BOOK.reserve(&who, l, 1_000, 10, 0).unwrap();
        assert!(BOOK.settle_hold(h.id, 1, 1).unwrap_err().contains("names no transaction"));
        assert_eq!(BOOK.held(&l).unwrap(), 10_000, "a refusal leaves the hold");
        BOOK.attach(h.id, "0xCD", signed_as(1)).unwrap();
        let c = BOOK.settle_hold(h.id, 400, 10).unwrap();
        assert_eq!((c.tx_hash.as_str(), c.cost, c.markup), ("0xcd", 4_000, 0));
        assert_eq!(BOOK.account(&l, &who).unwrap().available, 996_000);
        assert_eq!(BOOK.settle_hold(h.id, 400, 10).unwrap_err(), format!("no gas hold {}", h.id));
    }

    #[test]
    fn a_balance_keeps_its_newest_charges() {
        let (l, who) = (p(6), p(7));
        BOOK.credit(&l, &who, 1_000_000).unwrap();
        for tx in ["0x1", "0x2", "0x3"] {
            let h = BOOK.reserve(&who, l, 10, 1, 0).unwrap();
            BOOK.attach(h.id, tx, signed_as(1)).unwrap();
            BOOK.settle_tx(tx, 1, 1).unwrap();
        }
        let kept: Vec<String> = BOOK.charges(&l, &who).unwrap().into_iter().map(|c| c.tx_hash).collect();
        assert_eq!(kept, vec!["0x2", "0x3"]);
    }

    #[test]
    fn a_surplus_is_shared_by_the_markup_paid_and_never_over() {
        assert_eq!(pro_rata(100, &[1, 1, 2]), vec![25, 25, 50]);
        assert_eq!(pro_rata(10, &[1, 1, 1]), vec![3, 3, 3], "rounded down, the rest kept");
        assert_eq!(pro_rata(10, &[0, 0]), vec![0, 0]);
        let big = u128::MAX / 2;
        let s = pro_rata(big, &[big, big]);
        assert_eq!(s, vec![big / 2, big / 2], "no overflow in the product");
        let t = GasTotals { spent: 0, markup: 100, refill_costs: 30, credited: 20 };
        assert_eq!(t.surplus(), 50);
        assert_eq!(GasTotals { markup: 10, refill_costs: 30, ..t }.surplus(), 0, "a loss is no surplus");
        let l = p(8);
        BOOK.credit(&l, &p(9), 1_000).unwrap();
        BOOK.credit(&l, &p(10), 1_000).unwrap();
        pay(&l, &p(9), 10);
        pay(&l, &p(10), 30);
        assert_eq!(BOOK.credit_surplus(&l).unwrap(), 40);
        assert_eq!((BOOK.account(&l, &p(9)).unwrap().available, BOOK.account(&l, &p(10)).unwrap().available), (1_010, 1_030));
        assert_eq!(BOOK.credit_surplus(&l).unwrap(), 0, "credited once");
    }

    /// Book `markup` as paid by `who` on `l`, as a settled charge does.
    fn pay(l: &Principal, who: &Principal, markup: u128) {
        let mut a = BOOK.account(l, who).unwrap();
        a.markup += markup;
        BOOK.save(l, who, &a);
        let mut t = BOOK.totals(l).unwrap();
        t.markup += markup;
        BOOK.save_totals(l, &t);
    }

    /// What `who` has had back out of the surplus on `l`.
    fn back(l: &Principal, who: &Principal) -> u128 {
        BOOK.account(l, who).unwrap().credited
    }

    /// A payer already credited what it paid has no share of what others
    /// pay later: by lifetime markup (until 2026-12) the second credit here
    /// gave X 50 of Y's 100.
    #[test]
    fn a_surplus_goes_to_who_paid_it_and_not_again_to_who_had_it_back() {
        let (l, x, y, z) = (p(40), p(41), p(42), p(43));
        pay(&l, &x, 100);
        assert_eq!(BOOK.credit_surplus(&l), Ok(100));
        pay(&l, &y, 100);
        assert_eq!(BOOK.credit_surplus(&l), Ok(100));
        assert_eq!((back(&l, &x), back(&l, &y)), (100, 100), "X is not paid again, Y is not short");
        assert_eq!(BOOK.account(&l, &y).unwrap().available, 100);
        // A third: X pays again, Z for the first time, Y nothing.
        pay(&l, &x, 30);
        pay(&l, &z, 60);
        assert_eq!(BOOK.credit_surplus(&l), Ok(90));
        assert_eq!((back(&l, &x), back(&l, &y), back(&l, &z)), (130, 100, 60));
        assert_eq!(BOOK.credit_surplus(&l), Ok(0), "all returned, none to share");
        assert_eq!(BOOK.totals(&l).unwrap(), GasTotals { spent: 0, markup: 290, refill_costs: 0, credited: 290 });
    }

    /// What refills cost is borne in proportion to what each is still out,
    /// and a later surplus goes by what each is then out.
    #[test]
    fn a_refill_cost_is_shared_by_what_each_is_still_out() {
        let (l, x, y) = (p(44), p(45), p(46));
        pay(&l, &x, 100);
        pay(&l, &y, 300);
        let mut t = BOOK.totals(&l).unwrap();
        t.refill_costs = 200;
        BOOK.save_totals(&l, &t);
        assert_eq!(BOOK.credit_surplus(&l), Ok(200));
        assert_eq!((back(&l, &x), back(&l, &y)), (50, 150));
        // X pays 50 more: out 100 against Y's 150, of a surplus of 50.
        pay(&l, &x, 50);
        assert_eq!(BOOK.credit_surplus(&l), Ok(50));
        assert_eq!((back(&l, &x), back(&l, &y)), (70, 180));
    }

    /// Shares round down; what that leaves stays in the surplus for the
    /// next credit, and is in no balance meanwhile.
    #[test]
    fn what_rounding_leaves_of_a_surplus_stays_in_it() {
        let (l, who) = (p(47), [p(48), p(49), p(50)]);
        for w in &who {
            pay(&l, w, 5);
        }
        let mut t = BOOK.totals(&l).unwrap();
        t.refill_costs = 5;
        BOOK.save_totals(&l, &t);
        assert_eq!(BOOK.totals(&l).unwrap().surplus(), 10);
        assert_eq!(BOOK.credit_surplus(&l), Ok(9), "3 each of 10");
        assert_eq!(who.iter().map(|w| BOOK.account(&l, w).unwrap().available).collect::<Vec<_>>(), vec![3, 3, 3]);
        assert_eq!(BOOK.totals(&l).unwrap().surplus(), 1);
        assert_eq!(BOOK.credit_surplus(&l), Ok(0), "1 among three is none each");
        assert_eq!(BOOK.totals(&l).unwrap().surplus(), 1, "kept");
        // The first pays 2 more: a surplus of 3 among 4, 2 and 2 still out.
        pay(&l, &who[0], 2);
        assert_eq!(BOOK.credit_surplus(&l), Ok(1));
        assert_eq!(who.iter().map(|w| BOOK.account(&l, w).unwrap().available).collect::<Vec<_>>(), vec![4, 3, 3]);
        assert_eq!(BOOK.totals(&l).unwrap().surplus(), 2, "never in a balance, never lost");
    }

    /// A book as the rule before 2026-12 left it: X paid 100 and has had
    /// 150 back, 50 of it Y's. Nothing is taken from X; it has no share
    /// until what it has paid passes what it has had, and then only of the
    /// part past it. Y's 50 are gone with the totals as they are: the
    /// surplus is what was collected less what was credited, to whomever.
    #[test]
    fn a_balance_credited_more_than_it_paid_under_the_old_rule_waits() {
        let (l, x, y) = (p(51), p(52), p(53));
        let stored = |who: &Principal, markup: u128, credited: u128| {
            let key = format!("gas:account:{}:{}", l.to_text(), who.to_text());
            let json = format!(r#"{{"available":{credited},"deposited":0,"withdrawn":0,"created_ns":1,"reserved":0,"spent":0,"markup":{markup},"credited":{credited}}}"#);
            TestHost.set(&key, json.into_bytes());
        };
        stored(&x, 100, 150);
        stored(&y, 100, 50);
        BOOK.save_totals(&l, &GasTotals { spent: 0, markup: 200, refill_costs: 0, credited: 200 });
        assert_eq!(BOOK.credit_surplus(&l), Ok(0), "nothing to share, and no underflow");
        pay(&l, &x, 20);
        pay(&l, &y, 20);
        // X is out nothing (120 paid, 150 had), Y 70, of a surplus of 40.
        assert_eq!(BOOK.credit_surplus(&l), Ok(40));
        assert_eq!((back(&l, &x), back(&l, &y)), (150, 90), "all of it to Y");
        pay(&l, &x, 40);
        // X is out 10 (160 paid, 150 had), Y 30, of a surplus of 40.
        assert_eq!(BOOK.credit_surplus(&l), Ok(40));
        assert_eq!((back(&l, &x), back(&l, &y)), (160, 120));
        assert_eq!(BOOK.account(&l, &x).unwrap().available, 160, "what X had is still X's");
    }

    /// Totals that say more was collected than the balances paid (they are
    /// two stored values) credit no balance past what it is out.
    #[test]
    fn a_share_is_never_more_than_the_balance_is_out() {
        let (l, x) = (p(54), p(55));
        pay(&l, &x, 10);
        BOOK.save_totals(&l, &GasTotals { spent: 0, markup: 500, refill_costs: 0, credited: 0 });
        assert_eq!(BOOK.credit_surplus(&l), Ok(10));
        assert_eq!(back(&l, &x), 10);
        assert_eq!(BOOK.credit_surplus(&l), Ok(0));
    }

    /// Any run of payments, refill costs and credits: a credit is never
    /// more than the surplus, no balance has had back more than it paid,
    /// what the balances had is what the totals say was credited, and that
    /// with the refill costs is never more than the markup collected.
    #[test]
    fn no_run_of_payments_and_credits_gives_back_more_than_was_paid() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        for run in 0..40u8 {
            let l = Principal::from_slice(&[200, run]);
            let who: Vec<Principal> = (0..1 + next(6) as u8).map(|i| Principal::from_slice(&[201, run, i])).collect();
            for _ in 0..60 {
                match next(10) {
                    0..=5 => {
                        let payer = next(who.len() as u64) as usize;
                        let most = if next(4) == 0 { 1_000_000_000_000_000_000 } else { 50 };
                        pay(&l, &who[payer], next(most) as u128);
                    }
                    6 => {
                        // A refill's cost, of no more than the surplus: the
                        // markup is set to cover what refills cost.
                        let mut t = BOOK.totals(&l).unwrap();
                        t.refill_costs += next(t.surplus().min(u64::MAX as u128 - 1) as u64 + 1) as u128;
                        BOOK.save_totals(&l, &t);
                    }
                    _ => {
                        let surplus = BOOK.totals(&l).unwrap().surplus();
                        let before: Vec<u128> = who.iter().map(|w| BOOK.account(&l, w).unwrap().available).collect();
                        let given = BOOK.credit_surplus(&l).unwrap();
                        let after: Vec<u128> = who.iter().map(|w| BOOK.account(&l, w).unwrap().available).collect();
                        assert!(given <= surplus, "run {run}: {given} of {surplus}");
                        assert_eq!(after.iter().sum::<u128>() - before.iter().sum::<u128>(), given, "run {run}");
                        assert!(surplus - given < who.len() as u128, "run {run}: only rounding is kept");
                    }
                }
                let t = BOOK.totals(&l).unwrap();
                let accounts = BOOK.accounts(&l).unwrap();
                assert!(accounts.iter().all(|(_, a)| a.credited <= a.markup && a.available == a.credited), "run {run}");
                assert_eq!(accounts.iter().map(|(_, a)| a.credited).sum::<u128>(), t.credited, "run {run}");
                assert!(t.credited + t.refill_costs <= t.markup, "run {run}");
            }
        }
    }

    /// A stored value that does not decode is a refusal that names its key,
    /// and stays as it is: read as empty (until 2026-12) the open holds were
    /// forgotten, and the next reserve wrote a list without them.
    #[test]
    fn holds_that_do_not_decode_are_a_refusal_and_never_written_over() {
        let (l, who) = (p(20), p(21));
        assert_eq!(BOOK.holds(), Ok(vec![]), "none stored is none");
        BOOK.credit(&l, &who, 1_000_000).unwrap();
        let h = BOOK.reserve(&who, l, 1_000, 10, 0).unwrap();
        BOOK.attach(h.id, "0xEE", signed_as(1)).unwrap();
        let good = TestHost.get("gas:holds").unwrap();
        let before = BOOK.account(&l, &who).unwrap();
        let corrupt = br#"[{"id":"not a number"}]"#.to_vec();
        TestHost.set("gas:holds", corrupt.clone());
        let e = BOOK.holds().unwrap_err();
        assert!(e.contains("\"gas:holds\"") && e.contains("does not decode"), "{e}");
        assert!(BOOK.held(&l).is_err() && BOOK.stale_holds(&l, &who, u64::MAX).is_err());
        assert!(BOOK.reserve(&who, l, 1, 1, 0).unwrap_err().contains("gas:holds"));
        assert!(BOOK.attach(h.id, "0xFF", signed_as(2)).is_err());
        assert!(BOOK.release(h.id).is_err());
        assert!(BOOK.settle_tx("0xee", 1, 1).is_err());
        assert!(BOOK.settle_hold(h.id, 1, 1).unwrap_err().contains("gas:holds"));
        assert_eq!(TestHost.get("gas:holds"), Some(corrupt), "nothing was written over it");
        assert_eq!(BOOK.account(&l, &who).unwrap(), before, "and no refusal touched the balance");
        // Put right, the hold is there to settle.
        TestHost.set("gas:holds", good);
        assert_eq!(BOOK.held(&l), Ok(10_000));
        assert!(BOOK.settle_tx("0xee", 1, 1).unwrap().is_some());
    }

    /// A balance that does not decode is not an empty one: a credit to it
    /// would store the credit alone, and a hold on it would be taken and its
    /// amount given to no one.
    #[test]
    fn a_balance_that_does_not_decode_is_a_refusal_and_keeps_its_holds() {
        let (l, who) = (p(22), p(23));
        BOOK.credit(&l, &who, 1_000_000).unwrap();
        let h = BOOK.reserve(&who, l, 1_000, 10, 0).unwrap();
        let other = BOOK.reserve(&who, l, 1_000, 10, 0).unwrap();
        BOOK.attach(h.id, "0xA1", signed_as(1)).unwrap();
        let key = format!("gas:account:{}:{}", l.to_text(), who.to_text());
        let good = TestHost.get(&key).unwrap();
        TestHost.set(&key, b"{\"available\":".to_vec());
        let e = BOOK.account(&l, &who).unwrap_err();
        assert!(e.contains(&key), "{e}");
        assert!(BOOK.accounts(&l).is_err());
        assert!(BOOK.credit(&l, &who, 5).is_err());
        assert!(BOOK.covers(&l, &who, 1).unwrap_err().contains(&key));
        assert!(BOOK.debit_for_withdrawal(&l, &who, 1).is_err());
        assert!(BOOK.undo_withdrawal(&l, &who, 1).is_err());
        assert!(BOOK.reserve(&who, l, 1, 1, 0).is_err());
        assert!(BOOK.release(other.id).is_err());
        assert!(BOOK.settle_tx("0xa1", 1, 1).is_err());
        assert!(BOOK.settle_hold(h.id, 1, 1).is_err());
        assert!(BOOK.credit_surplus(&l).is_err());
        assert_eq!(TestHost.get(&key), Some(b"{\"available\":".to_vec()), "nothing was written over it");
        assert_eq!(BOOK.holds().unwrap().len(), 2, "both holds are still open");
        TestHost.set(&key, good);
        assert!(BOOK.release(other.id).unwrap().is_some());
        assert_eq!(BOOK.settle_hold(h.id, 1, 1).unwrap().cost, 1);
        assert_eq!(BOOK.account(&l, &who).unwrap().available, 999_999);
    }

    /// A settlement adds to the ledger's totals and the balance's charges:
    /// if either cannot be read, the hold stays and nothing is charged.
    #[test]
    fn totals_or_charges_that_do_not_decode_leave_the_hold_unsettled() {
        let (l, who) = (p(24), p(25));
        BOOK.credit(&l, &who, 1_000_000).unwrap();
        let h = BOOK.reserve(&who, l, 1_000, 10, 0).unwrap();
        BOOK.attach(h.id, "0xB1", signed_as(1)).unwrap();
        let before = BOOK.account(&l, &who).unwrap();
        let totals = format!("gas:totals:{}", l.to_text());
        let charges = format!("gas:charges:{}:{}", l.to_text(), who.to_text());
        for key in [&totals, &charges] {
            TestHost.set(key, b"oops".to_vec());
            let e = BOOK.settle_tx("0xb1", 1, 1).unwrap_err();
            assert!(e.contains(key.as_str()), "{e}");
            assert!(BOOK.settle_hold(h.id, 1, 1).is_err());
            assert_eq!(BOOK.held(&l), Ok(10_000), "the hold stays");
            assert_eq!(BOOK.account(&l, &who).unwrap(), before);
            assert_eq!(TestHost.get(key), Some(b"oops".to_vec()));
            TestHost.remove(key);
        }
        TestHost.set(&totals, b"oops".to_vec());
        assert!(BOOK.totals(&l).is_err() && BOOK.credit_surplus(&l).is_err());
        TestHost.set(&charges, b"oops".to_vec());
        assert!(BOOK.charges(&l, &who).is_err());
        TestHost.remove(&totals);
        TestHost.remove(&charges);
        TestHost.set("gas:last_hold", b"\"x\"".to_vec());
        assert!(BOOK.reserve(&who, l, 1, 1, 0).unwrap_err().contains("gas:last_hold"));
        assert_eq!(BOOK.account(&l, &who).unwrap(), before, "a refused reserve holds nothing");
        TestHost.remove("gas:last_hold");
        assert!(BOOK.settle_tx("0xb1", 1, 1).unwrap().is_some());
    }

    /// One balance that cannot be read credits no surplus to any: the
    /// shares are of all of them.
    #[test]
    fn a_surplus_is_not_shared_past_a_balance_that_does_not_decode() {
        let l = p(26);
        for (who, markup) in [(p(27), 10), (p(28), 30)] {
            let mut a = BOOK.credit(&l, &who, 1_000).unwrap();
            a.markup = markup;
            BOOK.save(&l, &who, &a);
        }
        BOOK.save_totals(&l, &GasTotals { spent: 0, markup: 40, refill_costs: 0, credited: 0 });
        let key = format!("gas:account:{}:{}", l.to_text(), p(28).to_text());
        let good = TestHost.get(&key).unwrap();
        TestHost.set(&key, b"[]".to_vec());
        assert!(BOOK.credit_surplus(&l).unwrap_err().contains(&key));
        assert_eq!(BOOK.account(&l, &p(27)).unwrap().available, 1_000, "none credited");
        assert_eq!(BOOK.totals(&l).unwrap().credited, 0);
        TestHost.set(&key, good);
        assert_eq!(BOOK.credit_surplus(&l), Ok(40));
    }
}
