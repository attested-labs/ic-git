//! The store swept: every object no ref of any repo reaches is erased,
//! its bytes and its mark.
//!
//! Nothing else takes an object out of the store. A push adds, a branch
//! deleted leaves what it held, and a history replaced (reset.rs) leaves
//! its trees and files where they were, read by whoever names one. The
//! sweep is how what is no longer anyone's stops being held at all: an
//! operator's call, since the store is every repo's, and one that can
//! erase nothing a repo has, since what it keeps is what the refs reach.
//!
//! It runs on a frozen store (transfer.rs), a page a call, and in two
//! parts. The first walks from every ref of every repo to everything a
//! clone of it would be sent, each object read as a clone reads it
//! (`pack::children_as_stored`): what is kept. The second goes through
//! the store's ids and erases each one the first did not meet. Frozen,
//! no push lands, no upload stores, no ref moves and no history is
//! reset, so what the first part found is still what the refs reach when
//! the second erases. Before anything is erased, every mark of an object
//! not kept is taken away, so a sweep that stops part way leaves no mark
//! on what it has begun to take apart; the walk is dropped if the store thaws before it
//! is done, or an import writes it (`transfer::thaws`), and begun again.
//! A digest of the store taken before is forgotten. What an upload stored and had not yet
//! landed is erased with the rest, and the upload is begun again.
//!
//! The marks stay right (`store::shown_whole`): an object erased had no
//! ref reaching it, so nothing kept names it, and any marked object that
//! names it is erased too, with its mark. A withdrawn commit is erased
//! when it is withdrawn, and its id stays withdrawn.
//!
//! The walk is kept on the heap: an upgrade while it runs drops it, and
//! the next call begins again. Nothing is erased before the whole of
//! what is kept is known, and a stored object that cannot be read as a
//! clone would read it stops the sweep with nothing erased.

use crate::store::{self, ObjectType, Oid};
use std::cell::RefCell;
use std::collections::BTreeSet;

/// How many ids a step of the second part looks at before it asks
/// whether to go on.
#[cfg(not(test))]
const ERASE_STEP: usize = 512;
/// In a test, few enough that each part spans pages.
#[cfg(test)]
const ERASE_STEP: usize = 2;

struct State {
    /// `transfer::thaws` when the walk began.
    thaws: u64,
    queue: Vec<Oid>,
    kept: BTreeSet<Oid>,
    /// The walk is done and the marks are gone through, after this id:
    /// every mark of an object not kept is taken away before anything
    /// is erased.
    unmarking: Option<Option<Oid>>,
    /// The erasing has begun, and is after this id.
    erasing: Option<Option<Oid>>,
    looked: u64,
    erased: u64,
    erased_bytes: u64,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// Where a sweep stands after a page.
#[derive(candid::CandidType, serde::Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Swept {
    /// The objects found to be kept so far: all of them, once `erasing`.
    pub kept: u64,
    /// Whether the walk of what is kept is done, and the erasing begun.
    pub erasing: bool,
    /// The ids the erasing has looked at.
    pub looked: u64,
    /// The objects erased, and the bytes they were stored in.
    pub erased: u64,
    pub erased_bytes: u64,
    /// The sweep is done: nothing is held that no ref reaches.
    pub done: bool,
}

/// One page of the sweep: as far as `more` allows, asked before each
/// object read and each step of ids. Called until it answers `done`.
pub fn page(more: &mut dyn FnMut() -> bool) -> Result<Swept, String> {
    if !crate::transfer::frozen() {
        forget();
        return Err("freeze first: a sweep is of a store that does not move, and erases what no ref reaches when it began".to_string());
    }
    crate::transfer::check_no_import()?;
    // A digest of this freeze, taken or under way, is of a store the
    // sweep changes: it starts again once the sweep is done.
    crate::transfer::forget_digest();
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let thaws = crate::transfer::thaws();
        if s.as_ref().is_some_and(|state| state.thaws != thaws) {
            *s = None;
        }
        let state = s.get_or_insert_with(|| {
            // What an upload holds or has staged rests on objects no ref
            // reaches yet.
            crate::upload::forget();
            State { thaws, queue: store::all_refs().into_iter().map(|(_, tip)| tip).collect(), kept: BTreeSet::new(), unmarking: None, erasing: None, looked: 0, erased: 0, erased_bytes: 0 }
        });
        let done = match step(state, more) {
            Ok(done) => done,
            Err(e) => {
                *s = None;
                return Err(e);
            }
        };
        let state = s.as_ref().expect("the sweep under way");
        let out = Swept { kept: state.kept.len() as u64, erasing: state.erasing.is_some(), looked: state.looked, erased: state.erased, erased_bytes: state.erased_bytes, done };
        if done {
            *s = None;
        }
        Ok(out)
    })
}

/// Drop a sweep under way: the store thawed, or the call was refused.
pub fn forget() {
    STATE.with(|s| *s.borrow_mut() = None);
}

fn step(state: &mut State, more: &mut dyn FnMut() -> bool) -> Result<bool, String> {
    if state.unmarking.is_none() && state.erasing.is_none() {
        while let Some(oid) = state.queue.pop() {
            if state.kept.contains(&oid) {
                continue;
            }
            if !more() {
                state.queue.push(oid);
                return Ok(false);
            }
            // A ref, a tag or a submodule's entry may name what the
            // store does not hold: nothing is kept for it.
            let Some(stored) = store::get_object_stored(&oid) else { continue };
            state.kept.insert(oid);
            if stored.object_type == ObjectType::Blob {
                continue;
            }
            // One stored before an object had a most it may be is not
            // inflated: it may take more than a message holds, at every
            // call (as `store::restream_page` leaves it). What it names
            // is then unknown, and the sweep stops with nothing erased.
            if stored.size as u64 > crate::pack::MAX_OBJECT {
                return Err(format!("{} {} is {} bytes, more than an object may be, and is not read: nothing is erased while what it names is unknown", stored.object_type.as_str(), store::oid_hex(&oid), stored.size));
            }
            let names = stored
                .content_metered(&mut |_| Ok(()))
                .and_then(|content| crate::pack::children_as_stored(stored.object_type, &content))
                .map_err(|e| format!("{} {} is not read ({e}): nothing is erased while what it names is unknown", stored.object_type.as_str(), store::oid_hex(&oid)))?;
            state.queue.extend(names.into_iter().filter(|n| !state.kept.contains(n)));
        }
        state.unmarking = Some(None);
    }
    // Every mark of an object not kept goes before any object does. The
    // erasing goes by id, not by what names what: a sweep that stops
    // part way (a thaw, an upgrade) has erased some of what a commit or
    // a tree not kept reaches and not yet the commit or the tree, and
    // its mark would say it is whole to the next push that names it.
    while let Some(after) = state.unmarking {
        if !more() {
            return Ok(false);
        }
        let ids = store::mark_ids(after.as_ref(), ERASE_STEP);
        let Some(last) = ids.last().copied() else {
            state.unmarking = None;
            state.erasing = Some(None);
            break;
        };
        let gone: Vec<Oid> = ids.into_iter().filter(|oid| !state.kept.contains(oid)).collect();
        store::unmark(&gone);
        state.unmarking = Some(Some(last));
    }
    loop {
        if !more() {
            return Ok(false);
        }
        let after = state.erasing.expect("the erasing begun");
        let ids = store::object_ids(after.as_ref(), ERASE_STEP);
        if ids.is_empty() {
            return Ok(true);
        }
        // An erasure reads the value it removes, which may be the most
        // an object can be: `more` is asked before each after the
        // step's first, and the place kept is the last id gone through.
        let mut first = true;
        for oid in ids {
            if !state.kept.contains(&oid) {
                if !first && !more() {
                    return Ok(false);
                }
                first = false;
                state.erased += 1;
                state.erased_bytes += store::erase(&oid);
            }
            state.looked += 1;
            state.erasing = Some(Some(oid));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> bool {
        true
    }

    fn sweep() -> Swept {
        let mut out = page(&mut all).unwrap();
        while !out.done {
            out = page(&mut all).unwrap();
        }
        out
    }

    #[test]
    fn a_sweep_erases_what_no_ref_reaches_and_nothing_else() {
        store::create_repo("swept").unwrap();
        let branch = store::head_target("swept").unwrap();
        let a = store::commit_file_for_tests("swept", "f", b"swept a", None);
        let b = store::commit_file_for_tests("swept", "f", b"swept b", Some(a));
        // A branch since deleted, and a file uploaded and never landed.
        let left = store::commit_file_for_tests("swept", "g", b"left behind", Some(a));
        store::show_whole(&left, ObjectType::Commit);
        store::set_ref("swept", &branch, b).unwrap();
        let stray = store::put_object(ObjectType::Blob, b"uploaded, never landed");
        // Another repo keeps what it reaches, a tag's target with it.
        store::create_repo("other").unwrap();
        let theirs = store::commit_file_for_tests("other", "f", b"theirs", None);
        let tagged = store::commit_file_for_tests("other", "f", b"tagged", None);
        store::set_ref("other", &store::head_target("other").unwrap(), theirs).unwrap();
        let tag = store::put_object(ObjectType::Tag, format!("object {}\ntype commit\ntag v1\n\nv1\n", store::oid_hex(&tagged)).as_bytes());
        store::set_ref("other", "refs/tags/v1", tag).unwrap();

        assert!(page(&mut all).unwrap_err().contains("freeze first"));
        crate::transfer::freeze().unwrap();
        let kept_before = crate::pack::closure(&[b, theirs, tag], &[]).unwrap().len() as u64;
        let out = sweep();
        assert_eq!((out.kept, out.erased, out.looked), (kept_before, 4, kept_before + 4), "the commit left behind with its tree and file, and the stray file");
        assert!(out.erased_bytes > 0);
        crate::transfer::unfreeze().unwrap();

        for gone in [left, stray] {
            assert!(store::export_object(&gone).is_none());
            assert!(store::shown_whole(&gone).is_none());
        }
        assert_eq!(crate::pack::closure(&[b, theirs, tag], &[]).unwrap().len() as u64, kept_before, "every ref is whole");
        assert!(crate::pack::marks_are_sound_for_tests().is_ok());
        // Swept again, there is nothing to erase.
        crate::transfer::freeze().unwrap();
        assert_eq!(sweep().erased, 0);
    }

    #[test]
    fn a_sweep_goes_a_page_at_a_time_and_begins_again_after_a_thaw() {
        store::create_repo("paged").unwrap();
        let mut tip = None;
        for i in 0..6 {
            tip = Some(store::commit_file_for_tests("paged", "f", format!("paged {i}").as_bytes(), tip));
        }
        let stray = store::put_object(ObjectType::Blob, b"a stray file");
        // Marks enough that going through them spans pages too.
        for (oid, object_type) in crate::pack::closure(&[tip.unwrap()], &[]).unwrap() {
            store::show_whole(&oid, object_type);
        }
        crate::transfer::freeze().unwrap();
        crate::transfer::digest_step().unwrap();
        assert!(crate::kv::get_bytes("transfer:digest").is_some());
        // Two objects a page.
        let mut pages = 0;
        let mut out = Swept::default();
        while !out.done {
            let mut left = 3;
            out = page(&mut || {
                left -= 1;
                left > 0
            })
            .unwrap();
            pages += 1;
            assert!(pages < 100);
        }
        assert!(pages > 5, "{pages}");
        assert_eq!((out.kept, out.erased), (18, 1));
        assert!(crate::kv::get_bytes("transfer:digest").is_none(), "a digest of the store before the sweep is forgotten");
        assert!(store::export_object(&stray).is_none());

        // Two strays next to each other in a step are erased a page
        // each, when a page has room for one.
        let strays: Vec<Oid> = (0..4).map(|i| store::put_object(ObjectType::Blob, format!("stray {i}").as_bytes())).collect();
        let mut calls = 0;
        let mut out = Swept::default();
        while !out.done {
            let mut left = 4;
            out = page(&mut || {
                left -= 1;
                left > 0
            })
            .unwrap();
            calls += 1;
            assert!(calls < 100);
        }
        assert_eq!(out.erased, 4);
        assert!(strays.iter().all(|s| store::export_object(s).is_none()));

        // A sweep that stops part way through its erasing leaves no mark
        // on what is not kept: a commit whose file is erased and which
        // is not yet erased itself is read by the next push that names
        // it, and found to lack the file.
        crate::transfer::unfreeze().unwrap();
        let left = store::commit_file_for_tests("paged", "g", b"left, its file erased first", tip);
        store::set_ref("paged", &store::head_target("paged").unwrap(), tip.unwrap()).unwrap();
        let mut marked = Vec::new();
        for (oid, object_type) in crate::pack::closure(&[left], &[tip.unwrap()]).unwrap() {
            store::show_whole(&oid, object_type);
            marked.push(oid);
        }
        assert_eq!(marked.len(), 3);
        crate::transfer::freeze().unwrap();
        let mut erased = 0;
        while erased == 0 {
            let mut left = 2;
            erased = page(&mut || {
                left -= 1;
                left > 0
            })
            .unwrap()
            .erased;
        }
        assert!(marked.iter().all(|oid| store::shown_whole(oid).is_none()), "no mark outlives the first object erased");
        assert_eq!(sweep().erased, 3);

        // A walk under way when the store thaws is dropped: a push since
        // may have set a ref at what the walk did not meet.
        let mut one = 2;
        assert!(!page(&mut || {
            one -= 1;
            one > 0
        })
        .unwrap()
        .done);
        crate::transfer::unfreeze().unwrap();
        let next = store::commit_file_for_tests("paged", "f", b"pushed after the thaw", tip);
        crate::transfer::freeze().unwrap();
        assert_eq!(sweep().erased, 0);
        assert!(crate::pack::closure(&[next], &[]).is_ok());
    }

    #[test]
    fn a_withdrawn_commit_is_erased_and_stays_withdrawn() {
        store::create_repo("erased").unwrap();
        let root = store::commit_file_for_tests("erased", "LICENSE", b"new terms, erased", None);
        store::set_ref("erased", "refs/heads/fresh", root).unwrap();
        let a = store::commit_file_for_tests("erased", "f", b"erased a", None);
        let old_file = store::put_object(ObjectType::Blob, b"erased a");
        assert_eq!(crate::reset::reset("erased", &root, &mut |_| Ok(())).unwrap().withdrawn, 1);
        assert!(store::export_object(&a).is_none(), "its bytes went when it was withdrawn");
        assert!(store::export_object(&old_file).is_some(), "its file is there until the sweep");
        // Stored again, by a push refused or an import, it is not kept.
        store::put_object(ObjectType::Commit, format!("tree {}\n\n8\n", store::oid_hex(&store::put_object(ObjectType::Tree, &{
            let mut t = b"100644 f\0".to_vec();
            t.extend_from_slice(old_file.as_slice());
            t
        }))).as_bytes());
        assert!(store::export_object(&a).is_none() && store::withdrawn(&a));

        crate::transfer::freeze().unwrap();
        assert_eq!(sweep().erased, 2, "the old tree and the old file");
        assert!(store::export_object(&old_file).is_none());
        assert!(store::withdrawn(&a));
        assert!(crate::pack::closure(&[root], &[]).is_ok());
    }
}
