//! Transfers in flight, kept durably until each is settled, so that none is
//! lost and none is made twice.
//!
//! A canister that moves a ledger's asset for others -- a deposit pulled
//! under an approval, a withdrawal sent out, ICP sent to the CMC -- cannot
//! learn the outcome of every call: a reply can be lost, fail to decode, or
//! be dropped by an upgrade that comes between the call and its handling.
//! The journal is how such a transfer is still settled exactly once:
//!
//! - **Recorded before anything moves**, under an id that is also the
//!   transfer's `created_at_time` ([`Journal::next_id`]: now in ns, bumped
//!   past the last, so two never share one). A replay with the same
//!   arguments within the ledger's dedup window is answered with the first
//!   transfer's block (`Duplicate`), so a transfer whose outcome is unknown
//!   is settled by making it again.
//! - **One attempt at a time** ([`Journal::claim`]): while one attempt waits
//!   on the ledger, another that read its own reply as the whole story could
//!   settle the entry under it. The claim is on the heap, as the attempt is.
//! - **An attempt marks itself out** ([`Journal::begin_attempt`]) in stable
//!   state before its call, and the mark is cleared when its reply is
//!   handled. An attempt that finds the mark set knows an earlier one's
//!   reply was never handled, so that one may have moved the asset.
//! - **Uncertain, from the first unknown on.** After an outcome is unknown,
//!   a refusal is no proof that nothing moved: a replay refused while the
//!   ledger is unavailable does not show the first attempt did not land.
//!   Only a block settles it then, or, past the dedup window, the
//!   operators ([`Journal::fail`], the failed list).
//! - **Settled ids are remembered** (the newest `settled_keep` of them), so
//!   a late finish of one already settled is answered, not refused.
//!
//! The canister keeps the state under keys it names ([`Keys`]), in its own
//! store ([`Host`]), as JSON: a canister that kept these lists itself before
//! keeps them where they were. A stored list that does not decode is never
//! read as an empty one (until 2026-12 it was, and the next write put a
//! list without its transfers over it): every read of one can refuse, with
//! an error that names its key, and writes nothing over it. A step that
//! moves a transfer from one list to another reads both before it writes
//! either.

use crate::host::{get_json, get_json_or_default, set_json, Host};
use crate::outcome::Moved;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::marker::PhantomData;

/// What a journal's records are found by: the transfer's id.
pub trait Id {
    fn id(&self) -> u64;
}

/// The part of an entry that records its attempts.
pub struct Attempt<'a> {
    /// The last attempt's error, if it failed.
    pub last_error: &'a mut Option<String>,
    /// An attempt's outcome was unknown: the transfer may have happened.
    pub uncertain: &'a mut bool,
    /// An attempt has sent its call and not yet handled the reply.
    pub in_flight: &'a mut bool,
}

/// A transfer the journal keeps: the canister's own record of it, with its
/// attempts, and what it becomes once settled or failed.
pub trait Entry: Id + Clone + Serialize + DeserializeOwned {
    /// What is remembered of it once settled: at least whose it was.
    type Settled: Id + Clone + Serialize + DeserializeOwned;
    /// What is kept of it for the operators when no replay can settle it.
    type Failed: Id + Clone + Serialize + DeserializeOwned;
    fn attempt(&mut self) -> Attempt<'_>;
    fn settled(&self) -> Self::Settled;
    fn failed(&self, error: &str, at_ns: u64) -> Self::Failed;
}

/// The keys a journal's state is stored under, in its host.
pub struct Keys {
    /// The transfers not yet settled.
    pub pending: &'static str,
    /// The transfers no replay can settle.
    pub failed: &'static str,
    /// The newest settled ids, to answer a late finish.
    pub settled: &'static str,
    /// The last id given out.
    pub last_id: &'static str,
}

/// The journal of one kind of transfer.
pub struct Journal<T> {
    host: &'static dyn Host,
    keys: Keys,
    settled_keep: usize,
    entry: PhantomData<fn() -> T>,
}

/// What a transfer's outcome did to its entry ([`Journal::resolve`]).
pub enum Resolution<T: Entry> {
    /// It happened, now: the entry, taken off the pending list and
    /// remembered as settled. Book what it moved.
    Happened(T),
    /// It happened, and an earlier call settled it.
    AlreadySettled(T::Settled),
    /// It happened, and the journal has no record of it.
    Missing,
    /// Refused, and no attempt's outcome was ever unknown: nothing moved.
    /// The entry, taken off the list (`None` if it was not on it), and the
    /// refusal. Undo what it took.
    Refused(Option<T>, String),
    /// Refused, but an earlier attempt's outcome is unknown, so the refusal
    /// does not show that nothing moved: it stays pending.
    RefusedUncertain(String),
    /// The outcome is unknown: it stays pending, uncertain, for a replay.
    Unknown(String),
    /// A replay past the ledger's dedup window: on the failed list, for the
    /// operators.
    Failed(String),
}

/// What a refusal of a transfer's call did to its entry ([`Journal::refused`]).
pub enum Refusal<T> {
    /// No attempt's outcome was ever unknown, so nothing moved: the entry,
    /// taken off the list (`None` if it was not on it). Undo what it took.
    Dropped(Option<T>),
    /// An earlier attempt's outcome is unknown, so the refusal does not show
    /// that nothing moved: the entry stays pending, its error noted.
    Kept,
}

thread_local! {
    /// The transfers an attempt is taking forward now, by journal (its
    /// pending key) and id. On the heap: an attempt does not outlive an
    /// upgrade, which drops its future.
    static CLAIMS: RefCell<BTreeSet<(&'static str, u64)>> = const { RefCell::new(BTreeSet::new()) };
}

/// The one attempt taking a transfer forward, until it is dropped: when the
/// attempt ends, however it ends (a trap after a reply drops it too, since
/// the attempt's future is dropped then).
#[derive(Debug)]
pub struct Claim {
    journal: &'static str,
    id: u64,
}

impl Drop for Claim {
    fn drop(&mut self) {
        CLAIMS.with(|c| c.borrow_mut().remove(&(self.journal, self.id)));
    }
}

impl<T: Entry> Journal<T> {
    /// A journal kept in `host` under `keys`, remembering the newest
    /// `settled_keep` settled ids.
    pub const fn new(host: &'static dyn Host, keys: Keys, settled_keep: usize) -> Self {
        Journal { host, keys, settled_keep, entry: PhantomData }
    }

    /// Every transfer not yet settled; none if none was ever stored.
    pub fn pending(&self) -> Result<Vec<T>, String> {
        get_json_or_default(self.host, self.keys.pending)
    }

    /// Every transfer no replay can settle.
    pub fn failed(&self) -> Result<Vec<T::Failed>, String> {
        get_json_or_default(self.host, self.keys.failed)
    }

    fn settled_list(&self) -> Result<Vec<T::Settled>, String> {
        get_json_or_default(self.host, self.keys.settled)
    }

    fn save_pending(&self, all: &[T]) {
        set_json(self.host, self.keys.pending, &all);
    }

    fn save_failed(&self, all: &[T::Failed]) {
        set_json(self.host, self.keys.failed, &all);
    }

    fn save_settled(&self, mut all: Vec<T::Settled>, s: T::Settled) {
        all.push(s);
        if all.len() > self.settled_keep {
            let drop = all.len() - self.settled_keep;
            all.drain(0..drop);
        }
        set_json(self.host, self.keys.settled, &all);
    }

    /// A fresh id: now in ns, bumped past the last one, so two transfers
    /// never share a `created_at_time` (the ledger would take the second for
    /// a replay of the first). The bump is nanoseconds, well inside a
    /// ledger's allowance for a time slightly in the future.
    pub fn next_id(&self) -> Result<u64, String> {
        let last = get_json::<u64>(self.host, self.keys.last_id)?.unwrap_or(0);
        let id = self.host.now_ns().max(last.saturating_add(1));
        set_json(self.host, self.keys.last_id, &id);
        Ok(id)
    }

    /// Record a transfer before anything moves. One with the same id is
    /// replaced.
    pub fn add(&self, entry: T) -> Result<(), String> {
        let mut all = self.pending()?;
        all.retain(|x| x.id() != entry.id());
        all.push(entry);
        self.save_pending(&all);
        Ok(())
    }

    /// Pending transfer `id`.
    pub fn get(&self, id: u64) -> Result<Option<T>, String> {
        Ok(self.pending()?.into_iter().find(|p| p.id() == id))
    }

    /// Change pending transfer `id`; false if there is none.
    pub fn update(&self, id: u64, f: impl FnOnce(&mut T)) -> Result<bool, String> {
        let mut all = self.pending()?;
        let Some(p) = all.iter_mut().find(|p| p.id() == id) else {
            return Ok(false);
        };
        f(p);
        self.save_pending(&all);
        Ok(true)
    }

    /// Start an attempt on transfer `id`, right before its call: if an
    /// earlier one sent its call and never handled the reply, the transfer
    /// may have happened, so it is uncertain from here on; then mark this
    /// attempt out. The entry as it now stands, or `None` if there is none.
    pub fn begin_attempt(&self, id: u64) -> Result<Option<T>, String> {
        let mut out = None;
        self.update(id, |p| {
            let a = p.attempt();
            if *a.in_flight {
                *a.uncertain = true;
                *a.last_error = Some("an earlier attempt's reply was never handled (an upgrade or a trap came between)".into());
            }
            *a.in_flight = true;
            out = Some(p.clone());
        })?;
        Ok(out)
    }

    /// Record a reply that leaves transfer `id` pending: its error, whether
    /// it leaves the outcome unknown, and that no attempt is out any more.
    pub fn note_error(&self, id: u64, error: &str, uncertain: bool) -> Result<(), String> {
        self.update(id, |p| {
            let a = p.attempt();
            *a.last_error = Some(error.to_string());
            *a.uncertain |= uncertain;
            *a.in_flight = false;
        })?;
        Ok(())
    }

    /// Remove and return pending transfer `id`: the one step that hands a
    /// transfer to exactly one settlement.
    pub fn take(&self, id: u64) -> Result<Option<T>, String> {
        let mut all = self.pending()?;
        let Some(i) = all.iter().position(|p| p.id() == id) else {
            return Ok(None);
        };
        let p = all.remove(i);
        self.save_pending(&all);
        Ok(Some(p))
    }

    /// Take pending transfer `id` as settled, and remember it. The settled
    /// ids are read before the transfer is taken: if they cannot be read it
    /// stays pending, not taken and then forgotten.
    pub fn settle(&self, id: u64) -> Result<Option<T>, String> {
        let settled = self.settled_list()?;
        let Some(p) = self.take(id)? else {
            return Ok(None);
        };
        self.save_settled(settled, p.settled());
        Ok(Some(p))
    }

    /// Remember a settled transfer, keeping the newest `settled_keep`.
    pub fn record_settled(&self, s: T::Settled) -> Result<(), String> {
        let all = self.settled_list()?;
        self.save_settled(all, s);
        Ok(())
    }

    /// Settled transfer `id`, if it is still remembered.
    pub fn settled(&self, id: u64) -> Result<Option<T::Settled>, String> {
        Ok(self.settled_list()?.into_iter().find(|s| s.id() == id))
    }

    /// Move pending transfer `id` to the failed list, for the operators.
    /// The failed list is read before the transfer is taken: if it cannot
    /// be read the transfer stays pending.
    pub fn fail(&self, id: u64, error: &str) -> Result<Option<T::Failed>, String> {
        let mut all = self.failed()?;
        let Some(p) = self.take(id)? else {
            return Ok(None);
        };
        let f = p.failed(error, self.host.now_ns());
        all.push(f.clone());
        self.save_failed(&all);
        Ok(Some(f))
    }

    /// Remove and return failed transfer `id`, once the operators have
    /// settled it by what the ledger shows.
    pub fn take_failed(&self, id: u64) -> Result<Option<T::Failed>, String> {
        let mut all = self.failed()?;
        let Some(i) = all.iter().position(|f| f.id() == id) else {
            return Ok(None);
        };
        let f = all.remove(i);
        self.save_failed(&all);
        Ok(Some(f))
    }

    /// Claim transfer `id` for one attempt, or `None` while another has it.
    /// The guard is made only once the claim is taken: one made for a
    /// refused claim would, on its drop, release the claim of the attempt
    /// that holds it.
    pub fn claim(&self, id: u64) -> Option<Claim> {
        let journal = self.keys.pending;
        CLAIMS.with(|c| c.borrow_mut().insert((journal, id))).then(|| Claim { journal, id })
    }

    /// Settle transfer `id` on what its one call's reply says moved: the
    /// whole policy for a transfer that is a single ledger call. One made of
    /// more steps (a transfer, then a notify) uses the parts for the step
    /// that moves the asset: `update` on its block, [`Journal::refused`],
    /// `note_error`, `fail`. An error is a list that could not be read: the
    /// transfer is as it was, still pending if it was, for a later call.
    pub fn resolve(&self, id: u64, moved: Moved) -> Result<Resolution<T>, String> {
        Ok(match moved {
            Moved::Block(_) => match self.settle(id)? {
                Some(p) => Resolution::Happened(p),
                None => self.settled(id)?.map(Resolution::AlreadySettled).unwrap_or(Resolution::Missing),
            },
            Moved::Refused(e) => match self.refused(id, &e)? {
                Refusal::Dropped(p) => Resolution::Refused(p, e),
                Refusal::Kept => Resolution::RefusedUncertain(e),
            },
            Moved::Unknown(e) => {
                self.note_error(id, &e, true)?;
                Resolution::Unknown(e)
            }
            Moved::Lost(e) => {
                self.fail(id, &e)?;
                Resolution::Failed(e)
            }
        })
    }

    /// A refusal of transfer `id`'s call: nothing moved, unless an earlier
    /// attempt's outcome is unknown, in which case it stays pending.
    pub fn refused(&self, id: u64, error: &str) -> Result<Refusal<T>, String> {
        if self.get(id)?.is_some_and(|mut p| *p.attempt().uncertain) {
            self.note_error(id, error, false)?;
            return Ok(Refusal::Kept);
        }
        Ok(Refusal::Dropped(self.take(id)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::testing::{set_now, TestHost};
    use candid::Nat;
    use serde::Deserialize;

    #[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
    struct Transfer {
        id: u64,
        who: u8,
        amount: u64,
        last_error: Option<String>,
        #[serde(default)]
        uncertain: bool,
        #[serde(default)]
        in_flight: bool,
    }

    #[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
    struct Done {
        id: u64,
        who: u8,
    }

    #[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
    struct Lost {
        id: u64,
        who: u8,
        error: String,
        at_ns: u64,
    }

    impl Id for Transfer {
        fn id(&self) -> u64 {
            self.id
        }
    }
    impl Id for Done {
        fn id(&self) -> u64 {
            self.id
        }
    }
    impl Id for Lost {
        fn id(&self) -> u64 {
            self.id
        }
    }

    impl Entry for Transfer {
        type Settled = Done;
        type Failed = Lost;
        fn attempt(&mut self) -> Attempt<'_> {
            Attempt { last_error: &mut self.last_error, uncertain: &mut self.uncertain, in_flight: &mut self.in_flight }
        }
        fn settled(&self) -> Done {
            Done { id: self.id, who: self.who }
        }
        fn failed(&self, error: &str, at_ns: u64) -> Lost {
            Lost { id: self.id, who: self.who, error: error.into(), at_ns }
        }
    }

    const KEYS: Keys = Keys { pending: "t:pending", failed: "t:failed", settled: "t:settled", last_id: "t:last_id" };
    const J: Journal<Transfer> = Journal::new(&TestHost, KEYS, 3);

    fn t(id: u64) -> Transfer {
        Transfer { id, who: (id % 7) as u8, amount: 100, last_error: None, uncertain: false, in_flight: false }
    }

    fn block() -> Moved {
        Moved::Block(Nat::from(1u64))
    }

    #[test]
    fn ids_are_unique_even_within_one_instant() {
        set_now(1_000);
        let (a, b) = (J.next_id().unwrap(), J.next_id().unwrap());
        assert_eq!((a, b), (1_000, 1_001));
        set_now(5_000);
        assert_eq!(J.next_id().unwrap(), 5_000);
        set_now(10);
        assert_eq!(J.next_id().unwrap(), 5_001, "never back in time");
    }

    #[test]
    fn a_transfer_that_happened_is_settled_once_and_remembered() {
        J.add(t(10)).unwrap();
        assert!(matches!(J.resolve(10, block()).unwrap(), Resolution::Happened(p) if p == t(10)));
        assert!(J.get(10).unwrap().is_none());
        assert!(matches!(J.resolve(10, block()).unwrap(), Resolution::AlreadySettled(s) if s == Done { id: 10, who: 3 }));
        assert!(matches!(J.resolve(11, block()).unwrap(), Resolution::Missing));
    }

    #[test]
    fn only_the_newest_settled_are_remembered() {
        for id in 20..25 {
            J.add(t(id)).unwrap();
            J.settle(id).unwrap();
        }
        assert!(J.settled(21).unwrap().is_none());
        assert!(J.settled(22).unwrap().is_some() && J.settled(24).unwrap().is_some());
    }

    #[test]
    fn a_refusal_drops_the_transfer_unless_an_earlier_outcome_is_unknown() {
        J.add(t(30)).unwrap();
        assert!(matches!(J.resolve(30, Moved::Refused("BadFee".into())).unwrap(), Resolution::Refused(Some(p), e) if p.id == 30 && e == "BadFee"));
        assert!(J.get(30).unwrap().is_none());
        assert!(matches!(J.resolve(30, Moved::Refused("BadFee".into())).unwrap(), Resolution::Refused(None, _)));
        // After an unknown outcome a refusal settles nothing: only a block does.
        J.add(t(31)).unwrap();
        assert!(matches!(J.resolve(31, Moved::Unknown("reply lost".into())).unwrap(), Resolution::Unknown(_)));
        assert!(matches!(J.resolve(31, Moved::Refused("TemporarilyUnavailable".into())).unwrap(), Resolution::RefusedUncertain(_)));
        let still = J.get(31).unwrap().unwrap();
        assert!(still.uncertain && !still.in_flight);
        assert_eq!(still.last_error.as_deref(), Some("TemporarilyUnavailable"));
        assert!(matches!(J.resolve(31, block()).unwrap(), Resolution::Happened(_)));
    }

    #[test]
    fn an_attempt_cut_off_before_its_reply_leaves_the_transfer_uncertain() {
        J.add(t(40)).unwrap();
        let first = J.begin_attempt(40).unwrap().unwrap();
        assert!(first.in_flight && !first.uncertain);
        // An upgrade: the reply is never handled. The next attempt sees it.
        let next = J.begin_attempt(40).unwrap().unwrap();
        assert!(next.uncertain && next.in_flight, "{next:?}");
        assert!(matches!(J.resolve(40, Moved::Refused("BadFee".into())).unwrap(), Resolution::RefusedUncertain(_)));
        assert!(!J.get(40).unwrap().unwrap().in_flight, "its reply was handled");
        assert!(J.begin_attempt(41).unwrap().is_none());
    }

    #[test]
    fn a_lost_transfer_goes_to_the_operators_and_comes_back_once() {
        set_now(7_000);
        J.add(t(50)).unwrap();
        assert!(matches!(J.resolve(50, Moved::Lost("too old".into())).unwrap(), Resolution::Failed(_)));
        assert!(J.get(50).unwrap().is_none());
        let f = J.failed().unwrap().into_iter().find(|f| f.id == 50).unwrap();
        assert_eq!(f, Lost { id: 50, who: 1, error: "too old".into(), at_ns: 7_000 });
        assert_eq!(J.take_failed(50).unwrap(), Some(f));
        assert_eq!(J.take_failed(50).unwrap(), None);
    }

    #[test]
    fn one_attempt_at_a_time_takes_a_transfer_forward() {
        let held = J.claim(60).unwrap();
        assert!(J.claim(60).is_none());
        // A refused claim takes nothing from the one that holds: the next
        // is refused too, for as long as the first is held.
        assert!(J.claim(60).is_none(), "a refusal released the claim it was refused by");
        // Another transfer is not held by it.
        drop(J.claim(61).unwrap());
        drop(held);
        drop(J.claim(60).unwrap());
        // Nor is the same id in another journal.
        const OTHER: Journal<Transfer> =
            Journal::new(&TestHost, Keys { pending: "o:pending", failed: "o:failed", settled: "o:settled", last_id: "o:last_id" }, 3);
        let mine = J.claim(62).unwrap();
        drop(OTHER.claim(62).unwrap());
        drop(mine);
    }

    /// The stored form is the entry's own JSON, so a canister that kept the
    /// list itself reads what it wrote, fields added since included.
    #[test]
    fn the_lists_are_the_entries_own_json() {
        J.add(t(70)).unwrap();
        let bytes = TestHost.get("t:pending").unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v.as_array().unwrap().iter().any(|e| e["id"] == 70 && e["in_flight"] == false));
        let old = br#"[{"id":71,"who":2,"amount":5,"last_error":null}]"#.to_vec();
        TestHost.set("t:pending", old);
        let p = J.get(71).unwrap().unwrap();
        assert!(!p.uncertain && !p.in_flight, "an entry written before the attempt marks reads as none");
    }

    /// A pending list that does not decode is a refusal that names its key,
    /// and stays as it is: read as empty (until 2026-12) the transfers on it
    /// were forgotten, and the next one recorded wrote a list without them.
    #[test]
    fn a_pending_list_that_does_not_decode_is_a_refusal_and_never_written_over() {
        const K: Keys = Keys { pending: "c:pending", failed: "c:failed", settled: "c:settled", last_id: "c:last_id" };
        const C: Journal<Transfer> = Journal::new(&TestHost, K, 3);
        assert!(C.pending().unwrap().is_empty() && C.failed().unwrap().is_empty(), "none stored is none");
        assert!(C.settled(1).unwrap().is_none());
        C.add(t(80)).unwrap();
        let corrupt = br#"[{"id":80,"who":"#.to_vec();
        TestHost.set("c:pending", corrupt.clone());
        let e = C.pending().unwrap_err();
        assert!(e.contains("\"c:pending\"") && e.contains("does not decode"), "{e}");
        assert!(C.get(80).is_err());
        assert!(C.add(t(81)).is_err());
        assert!(C.update(80, |p| p.amount = 0).is_err());
        assert!(C.begin_attempt(80).is_err());
        assert!(C.note_error(80, "e", true).is_err());
        assert!(C.take(80).is_err() && C.settle(80).is_err() && C.fail(80, "e").is_err());
        assert!(C.refused(80, "e").is_err());
        for moved in [block(), Moved::Refused("r".into()), Moved::Unknown("u".into()), Moved::Lost("l".into())] {
            assert!(C.resolve(80, moved).is_err());
        }
        assert_eq!(TestHost.get("c:pending"), Some(corrupt), "nothing was written over it");
        assert!(TestHost.get("c:failed").is_none() && TestHost.get("c:settled").is_none(), "nor beside it");
    }

    /// A transfer is taken off the pending list only once the list it goes
    /// to has been read: one that cannot be leaves it pending, for a later
    /// call, not taken and then dropped.
    #[test]
    fn a_transfer_stays_pending_when_the_list_it_would_move_to_does_not_decode() {
        const K: Keys = Keys { pending: "d:pending", failed: "d:failed", settled: "d:settled", last_id: "d:last_id" };
        const D: Journal<Transfer> = Journal::new(&TestHost, K, 3);
        D.add(t(90)).unwrap();
        TestHost.set("d:settled", b"{".to_vec());
        assert!(D.resolve(90, block()).err().unwrap().contains("d:settled"));
        assert!(D.settle(90).is_err() && D.settled(90).is_err());
        assert!(D.record_settled(Done { id: 1, who: 1 }).is_err());
        assert_eq!(D.get(90).unwrap(), Some(t(90)), "still pending");
        assert_eq!(TestHost.get("d:settled"), Some(b"{".to_vec()));
        TestHost.remove("d:settled");
        TestHost.set("d:failed", b"7".to_vec());
        assert!(D.resolve(90, Moved::Lost("too old".into())).err().unwrap().contains("d:failed"));
        assert!(D.fail(90, "e").is_err() && D.take_failed(90).is_err() && D.failed().is_err());
        assert_eq!(D.get(90).unwrap(), Some(t(90)), "still pending");
        assert_eq!(TestHost.get("d:failed"), Some(b"7".to_vec()));
        TestHost.remove("d:failed");
        assert!(matches!(D.resolve(90, block()).unwrap(), Resolution::Happened(_)));
        // The last id given out: read as none, the next could repeat one.
        TestHost.set("d:last_id", b"\"x\"".to_vec());
        assert!(D.next_id().unwrap_err().contains("d:last_id"));
        assert_eq!(TestHost.get("d:last_id"), Some(b"\"x\"".to_vec()));
    }
}
