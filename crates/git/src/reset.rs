//! A repo's history replaced, by its owner: the deploy branch is set to a
//! commit that does not descend from its tip, and the commits left behind
//! are withdrawn (`store::withdrawn`), read by no one from then on.
//!
//! A push moves the deploy branch forward and no other way (receive.rs
//! `check_one`, `still_applies`), and the store gives any object to
//! whoever names its id, whichever repo's refs reach it. So history that
//! is to be public no longer is not put out of reach by a ref alone: its
//! commits are named in every record made of them. The reset is the one
//! way a deploy branch leaves its history, and it takes the history's
//! commits out of every read with it.
//!
//! A withdrawn commit is erased, and its id kept so that it is not held
//! again. What the reset does not do: it erases no tree and no blob. The
//! ones the new history shares are its own, and the id of one it does
//! not share is learned from a withdrawn commit or from the bytes
//! themselves; a sweep of the store erases those (sweep.rs), with
//! whatever else no ref reaches. And it withdraws only what the old tip reached
//! that no ref of any repo reaches afterwards: a commit another repo
//! holds is that repo's still, and one that no ref reached before the
//! reset either (what a deleted branch left) is not met by its walk.
//!
//! Who may ask is the authority's to say (tenancy.rs `reset_history`);
//! this side takes the call from the authority alone, and refuses a repo
//! whose site follows votes, whatever the authority found.

use crate::graph::Ancestors;
use crate::store::{self, ObjectType, Oid};
use std::collections::BTreeSet;

/// Why a reset that one message cannot read is refused.
pub const TOO_MUCH: &str = "the store's history is more than one message reads: this canister's histories are not reset by a call";

/// What a reset did.
#[derive(Debug, PartialEq, Eq)]
pub struct Reset {
    /// The deploy branch's tip before it, if it moved.
    pub old: Option<Oid>,
    /// How many commits it withdrew.
    pub withdrawn: u64,
}

/// Set `repo`'s deploy branch to `new`, a commit one of its other refs
/// reaches, and withdraw the commits only its old tip reached. Nothing
/// is changed unless all of it is: the walks come first, and `work`
/// stopping one refuses the reset as it found the repo.
///
/// Two walks, each of commits and tags alone, their first lines read.
/// The first is of what every ref of every repo reaches once the branch
/// is at `new`, which is the store's whole history: what is kept. The
/// second is of the old tip's history, and stops wherever it meets the
/// first: what it reads is what is withdrawn. Then every mark in the
/// store is looked at, and a commit's or a tag's that the first walk did
/// not meet is taken away (`store::marks_outside`): a commit no ref
/// reaches, left by a deleted branch, may be a child of what is
/// withdrawn, and its mark would let a push set a branch at it unread.
/// A store whose history and marks are more than one message reads is
/// not reset by this.
///
/// Asked again once it is done, as the authority does when an answer is
/// lost, it finds the branch at `new` and says so, with nothing
/// withdrawn.
pub fn reset(repo: &str, new: &Oid, work: &mut store::Work) -> Result<Reset, String> {
    crate::transfer::check_unfrozen()?;
    let branch = store::head_target(repo).ok_or_else(|| format!("no such repo: {repo}"))?;
    if crate::site::gated(repo) {
        return Err("the repo's site and deploys follow votes on its commits: its history is not replaced while any are required".into());
    }
    let hex = store::oid_hex(new);
    let old = store::get_ref(repo, &branch).ok_or("the deploy branch has no commits yet: push to it")?;
    if old == *new {
        return Ok(Reset { old: None, withdrawn: 0 });
    }
    if !crate::graph::commit_of(repo, new, crate::graph::COMMIT_OF_WALK) {
        return Err(format!("{hex} is not a commit of {repo}: push it to another branch of the repo first"));
    }

    // What is kept: everything the refs reach with the branch at `new`.
    let key = format!("{repo}\0{branch}");
    let tips = store::all_refs().into_iter().map(|(k, tip)| if k == key { *new } else { tip });
    let mut kept: BTreeSet<Oid> = BTreeSet::new();
    let mut walk = Ancestors::stored(tips, true);
    while let Some(at) = walk.next() {
        work(0)?;
        if let Some((_, bytes)) = walk.read_metered(&at, work)? {
            work(bytes)?;
        }
        kept.insert(at);
    }

    // What is withdrawn: the old tip's commits, as far as the kept.
    let mut gone: Vec<Oid> = Vec::new();
    let mut walk = Ancestors::stored([old], false);
    while let Some(at) = walk.next() {
        if kept.contains(&at) {
            continue;
        }
        work(0)?;
        if let Some((object_type, bytes)) = walk.read_metered(&at, work)? {
            work(bytes)?;
            if object_type == ObjectType::Commit {
                gone.push(at);
            }
        }
    }

    // The marks a withdrawal leaves wrong: of commits and tags no ref
    // reaches, which may rest on what is withdrawn.
    let stale = match gone.is_empty() {
        true => Vec::new(),
        false => store::marks_outside(&kept, work)?,
    };

    store::set_ref(repo, &branch, *new)?;
    let withdrawn = gone.len() as u64;
    if withdrawn > 0 {
        store::withdraw(gone);
        store::unmark(&stale);
        // A tip staged by an upload, or a walk of one under way, may
        // rest on what is withdrawn now: each is begun again.
        crate::upload::forget();
    }
    crate::pulls::pushed(repo, &[branch], crate::clock::now_ns());
    Ok(Reset { old: Some(old), withdrawn })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receive;

    fn free(_: usize) -> Result<(), String> {
        Ok(())
    }

    /// A repo with three commits on its deploy branch and an unrelated
    /// root on `refs/heads/fresh`: the old three, and the root.
    fn repo(name: &str) -> ([Oid; 3], Oid) {
        store::create_repo(name).unwrap();
        let branch = store::head_target(name).unwrap();
        let root = store::commit_file_for_tests(name, "LICENSE", format!("new terms for {name}").as_bytes(), None);
        store::set_ref(name, "refs/heads/fresh", root).unwrap();
        let a = store::commit_file_for_tests(name, "f", format!("a of {name}").as_bytes(), None);
        let b = store::commit_file_for_tests(name, "f", format!("b of {name}").as_bytes(), Some(a));
        let c = store::commit_file_for_tests(name, "f", format!("c of {name}").as_bytes(), Some(b));
        assert_eq!(store::get_ref(name, &branch), Some(c));
        ([a, b, c], root)
    }

    #[test]
    fn a_reset_moves_the_branch_and_the_old_commits_are_read_by_no_one() {
        let (old, root) = repo("reset");
        let branch = store::head_target("reset").unwrap();
        // Shown whole, as a push's walk leaves them.
        for c in old {
            store::show_whole(&c, ObjectType::Commit);
        }
        let tree_of_old = store::get_object_parsed(&old[2]).map(|(_, c)| String::from_utf8(c).unwrap()[5..45].to_string()).unwrap();

        assert_eq!(reset("reset", &root, &mut free), Ok(Reset { old: Some(old[2]), withdrawn: 3 }));
        assert_eq!(store::get_ref("reset", &branch), Some(root));
        assert_eq!(store::withdrawn_count(), 3);
        for c in old {
            assert!(store::withdrawn(&c));
            assert!(store::get_object(&c).is_none(), "not read by its id");
            assert!(!store::has_object(&c));
            assert!(store::shown_whole(&c).is_none(), "its mark is not seen");
            assert!(!crate::graph::commit_of("reset", &c, 100));
            assert!(crate::pack::closure(&[c], &[]).is_err(), "not fetched by its id");
            assert!(store::export_object(&c).is_none(), "its bytes are erased");
        }
        // The new root is read as before, and a tree of the old history
        // is not withdrawn.
        assert!(store::get_object(&root).is_some());
        assert!(crate::pack::closure(&[root], &[]).is_ok());
        assert!(store::get_object(&store::parse_oid(&tree_of_old).unwrap()).is_some());
        // Asked again, it is done already.
        assert_eq!(reset("reset", &root, &mut free), Ok(Reset { old: None, withdrawn: 0 }));
        assert_eq!(store::withdrawn_count(), 3);
    }

    #[test]
    fn what_another_ref_reaches_is_kept() {
        let (old, root) = repo("keeps");
        // Another repo holds the first two commits, and a tag of this
        // one names the second.
        store::create_repo("fork").unwrap();
        store::set_ref("fork", &store::head_target("fork").unwrap(), old[0]).unwrap();
        let tag = store::put_object(ObjectType::Tag, format!("object {}\ntype commit\ntag v1\n\nv1\n", store::oid_hex(&old[1])).as_bytes());
        store::set_ref("keeps", "refs/tags/v1", tag).unwrap();

        assert_eq!(reset("keeps", &root, &mut free).unwrap().withdrawn, 1);
        assert!(store::withdrawn(&old[2]));
        assert!(!store::withdrawn(&old[1]) && !store::withdrawn(&old[0]));
        assert!(crate::pack::closure(&[tag], &[]).is_ok(), "the tag's history is whole");
        assert!(crate::pack::closure(&[old[0]], &[]).is_ok(), "and the other repo's");
    }

    #[test]
    fn a_reset_is_refused_whole_or_not_at_all() {
        let (old, root) = repo("refused");
        let branch = store::head_target("refused").unwrap();
        let none = store::parse_oid(&"ab".repeat(20)).unwrap();
        assert!(reset("no-such", &root, &mut free).unwrap_err().contains("no such repo"));
        assert!(reset("refused", &none, &mut free).unwrap_err().contains("not a commit of refused"));
        // Another repo's commit is not this one's.
        let (_, other) = repo("other");
        assert!(reset("refused", &other, &mut free).unwrap_err().contains("not a commit of refused"));
        // A walk the meter stops changes nothing.
        let mut left = 3;
        let mut stop = |_: usize| {
            left -= 1;
            if left == 0 { Err("out of room".to_string()) } else { Ok(()) }
        };
        assert_eq!(reset("refused", &root, &mut stop), Err("out of room".to_string()));
        assert_eq!(store::get_ref("refused", &branch), Some(old[2]));
        assert_eq!(store::withdrawn_count(), 0);
        // A repo whose site follows votes is not reset.
        assert!(crate::mirror::set_approved("refused", 1, Some(Vec::new())));
        assert!(reset("refused", &root, &mut free).unwrap_err().contains("follow votes"));
        assert_eq!(store::get_ref("refused", &branch), Some(old[2]));
    }

    /// A push's request for one command, with no pack.
    fn command(old: Option<Oid>, new: Oid, refname: &str) -> Vec<u8> {
        let zero = "0".repeat(40);
        let line = format!("{} {} {refname}\0report-status\n", old.map_or(zero, |o| store::oid_hex(&o)), store::oid_hex(&new));
        let mut body = crate::smart_http::pkt_line(line.as_bytes());
        body.extend_from_slice(b"0000");
        body
    }

    #[test]
    fn no_push_rests_on_a_withdrawn_commit() {
        let (old, root) = repo("rests");
        for c in old {
            store::show_whole(&c, ObjectType::Commit);
        }
        let branch = store::head_target("rests").unwrap();
        let left = store::commit_file_for_tests("rests", "f", b"left by a deleted branch", Some(old[2]));
        store::set_ref("rests", &branch, old[2]).unwrap();
        store::show_whole(&left, ObjectType::Commit);
        store::show_whole(&root, ObjectType::Commit);
        // A push checked before the reset and applied after it.
        let body = command(None, old[1], "refs/heads/kept-back");
        let request = receive::parse_request(&body).unwrap();
        let checked = receive::prepare("rests", &request, &body, &mut |_| Ok(())).ok().unwrap();
        reset("rests", &root, &mut free).unwrap();
        let report = String::from_utf8_lossy(&receive::handle("rests", request, checked).report).to_string();
        assert!(report.contains("ng refs/heads/kept-back objects were erased"), "{report}");
        assert_eq!(store::get_ref("rests", "refs/heads/kept-back"), None);

        // A branch set at a withdrawn commit by its id alone: its mark
        // is not seen, and it is not held.
        let report = String::from_utf8_lossy(&receive::apply("rests", receive::parse_request(&body).unwrap(), &body).report).to_string();
        assert!(report.contains("ng refs/heads/kept-back missing objects"), "{report}");
        assert_eq!(store::get_ref("rests", "refs/heads/kept-back"), None);

        // A child of the old tip that no ref reaches, left by a branch
        // since deleted: its mark went with the reset, and a branch set
        // at it is read, and found to rest on what is not held.
        let body = command(None, left, "refs/heads/left");
        let report = String::from_utf8_lossy(&receive::apply("rests", receive::parse_request(&body).unwrap(), &body).report).to_string();
        assert!(report.contains("ng refs/heads/left missing objects"), "{report}");
        assert!(store::shown_whole(&left).is_none() && store::shown_whole(&root).is_some());

        // And on top of the new root a push goes on as before.
        let next = store::commit_file_for_tests("rests", "f", b"after the reset", Some(root));
        assert_eq!(store::get_ref("rests", &branch), Some(next));
        assert!(crate::pack::closure(&[next], &[]).is_ok());
    }
}
