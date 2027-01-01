//! Turns: one call at a time through a stretch that awaits.
//!
//! A canister's messages interleave at every await, so work that must
//! not run twice at once (a timer's tick, a change to one repo's app
//! canister) takes a turn first and gives it back when it ends. The turn
//! is a guard, given back when dropped, and that is the point of it: a
//! trap in a callback after an await rolls back that callback's state
//! alone, and the IC then runs the call's cleanup, where ic-cdk drops
//! the future and what it holds. A flag set and cleared by hand stays
//! set after such a trap, until an upgrade. Until 2026-12 each of ten
//! such turns in the authority and git crates was its own guard type,
//! and one (the governor poll's) was a flag cleared by hand.
//!
//! The state is the caller's thread-local, on the heap: an upgrade ends
//! every call, and every turn with it.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::thread::LocalKey;

/// The one turn at something: a flag, up while it is taken.
pub struct Flag(&'static LocalKey<Cell<bool>>);

impl Flag {
    /// Take the turn, `None` while another holds it. The guard is made
    /// only once the turn is taken: one made for a refused turn would, on
    /// its drop, end the turn that holds it.
    pub fn take(flag: &'static LocalKey<Cell<bool>>) -> Option<Flag> {
        (!flag.with(|f| f.replace(true))).then(|| Flag(flag))
    }

    /// Is the turn taken?
    pub fn held(flag: &'static LocalKey<Cell<bool>>) -> bool {
        flag.with(|f| f.get())
    }
}

impl Drop for Flag {
    fn drop(&mut self) {
        self.0.with(|f| f.set(false));
    }
}

/// One turn for each key (a repo's name): the keys whose turn is taken.
pub struct Keyed(&'static LocalKey<RefCell<BTreeSet<String>>>, String);

impl Keyed {
    /// Take `key`'s turn, `None` while another holds it. Another key's is
    /// its own.
    pub fn take(keys: &'static LocalKey<RefCell<BTreeSet<String>>>, key: &str) -> Option<Keyed> {
        keys.with(|k| k.borrow_mut().insert(key.to_string())).then(|| Keyed(keys, key.to_string()))
    }
}

impl Drop for Keyed {
    fn drop(&mut self) {
        self.0.with(|k| k.borrow_mut().remove(&self.1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        static ONE: Cell<bool> = const { Cell::new(false) };
        static EACH: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
    }

    #[test]
    fn a_turn_is_one_at_a_time_and_given_back_when_dropped() {
        let first = Flag::take(&ONE).expect("free");
        assert!(Flag::take(&ONE).is_none() && Flag::held(&ONE), "a refused turn does not end the one that holds");
        drop(first);
        assert!(!Flag::held(&ONE) && Flag::take(&ONE).is_some());

        let a = Keyed::take(&EACH, "a").expect("free");
        assert!(Keyed::take(&EACH, "a").is_none(), "one at a time for a key");
        assert!(Keyed::take(&EACH, "b").is_some(), "another key's is its own, and was given back");
        assert!(Keyed::take(&EACH, "a").is_none(), "a refused turn does not end the one that holds");
        drop(a);
        assert!(Keyed::take(&EACH, "a").is_some());
    }

    /// What the guard is for: a future dropped part-way, as ic-cdk drops
    /// one whose callback trapped, gives its turn back.
    #[test]
    fn a_future_dropped_part_way_gives_its_turn_back() {
        let work = async {
            let _turn = Flag::take(&ONE).expect("free");
            std::future::pending::<()>().await;
        };
        let mut work = Box::pin(work);
        let waker = std::task::Waker::noop();
        assert!(std::future::Future::poll(work.as_mut(), &mut std::task::Context::from_waker(waker)).is_pending());
        assert!(Flag::held(&ONE));
        drop(work);
        assert!(!Flag::held(&ONE));
    }
}
