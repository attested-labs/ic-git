//! Pull requests: a stored request to merge one branch of a repo into
//! another (docs/TENANCY.md, "Pull requests").
//!
//! A request names a head branch and a base branch of the same repo, with
//! a title and a description. A writer of the repo opens it. Nothing here
//! writes a ref or makes a commit: a writer merges on their own machine
//! and pushes, and the request is marked merged by the push after which
//! the base branch's tip has the head's tip in its history (`pushed`). A
//! merge that keeps none of the head's commits (a squash, a rebase) is
//! not seen, and the request is closed by hand. Its reviews are the
//! ballots on the head's tip, which the authority holds and counts
//! (`cast_ballot`); a head that moves has a new tip, with no ballots yet.
//!
//! Each repo has a counter and an index (`pulls:<repo>`): the open
//! requests with their branches and the head's tip as last seen, and the
//! ids of the finished ones still kept. A request's record is its own key
//! (`pull:<repo>:<id>`). The bounds are the repo's: at most `MAX_OPEN`
//! open at once, and the newest `KEEP_DONE` finished ones kept, the
//! oldest dropped as another finishes; ids are never used again. So a
//! repo holds at most `MAX_OPEN + KEEP_DONE` records of a few KiB each,
//! and the map is bounded by the number of repos, each paid for.
//!
//! A push reads the index, one small value, and walks only when it moved
//! the head or the base of an open request: from each such base's tip,
//! looking for the tips of the requests into it, `PUSH_WALK` commits at
//! most for the whole push, read by their first lines. Past the bound a
//! request stays open, a later push looks again, and a read says what a
//! walk of its own finds (`head_in_base`).

use crate::store::{self, ObjectType, Oid};
use candid::{CandidType, Principal};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The longest title, in bytes.
pub const MAX_TITLE: usize = 200;
/// The longest description, in bytes. Plain text: a page shows it as
/// text and nothing reads markup in it.
pub const MAX_DESCRIPTION: usize = 4 << 10;
/// The longest branch name a request takes, in bytes.
pub const MAX_BRANCH: usize = 200;
/// Open requests one repo may hold at once.
pub const MAX_OPEN: usize = 100;
/// Finished requests (merged or closed) a repo keeps, newest first; the
/// oldest is dropped as another finishes.
pub const KEEP_DONE: usize = 100;
/// The most one `list` returns.
pub const LIST_PAGE: usize = 50;
/// Commits one push's look for merged requests loads at most, over every
/// base it moved or whose requests' heads it moved.
pub const PUSH_WALK: usize = 2_000;
/// Commits `open` loads at most to see that the head is not in the base
/// already, and a read to say whether it is.
pub const READ_WALK: usize = 2_000;
pub use crate::graph::WALK_BYTES;

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum PullState {
    Open,
    /// The base branch came to hold the head: `commit` is the base's tip
    /// at the push that showed it, `head` the head's tip it holds.
    Merged { commit: String, head: String, at_ns: u64 },
    /// Closed by hand, unmerged as far as this side saw: `head` is the
    /// head's tip as last seen when it was closed.
    Closed { by: Principal, at_ns: u64, head: String },
}

/// A request as stored.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Pull {
    pub id: u64,
    /// Branch names, without `refs/heads/`.
    pub head: String,
    pub base: String,
    pub title: String,
    pub description: String,
    pub author: Principal,
    pub opened_ns: u64,
    /// The head's tip when the request was opened (40 hex digits).
    pub head_at_open: String,
    pub state: PullState,
}

/// A request as a read gives it: the record, and where its branches are
/// now.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PullView {
    pub pull: Pull,
    /// The head branch's tip, or none once the branch is deleted.
    pub head_tip: Option<String>,
    /// The base branch's tip, or none once the branch is deleted.
    pub base_tip: Option<String>,
    /// The head's tip as this side last saw it. Of an open request:
    /// `head_tip` while the branch is there, and what it was before it
    /// went; what its ballots are on. Of a finished one: the tip it was
    /// merged or closed at, whatever the branch has done since.
    pub head_seen: String,
    /// For an open request `get` reads: whether the base holds the head
    /// already (a merge no push has shown yet, or one past a push's
    /// bound). None where the walk's bound did not answer, for a list,
    /// and for a finished request.
    pub head_in_base: Option<bool>,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PullPage {
    /// Newest first.
    pub pulls: Vec<PullView>,
    /// The position to ask for next, if there are more.
    pub next: Option<u64>,
    /// How many requests of the asked state the repo holds.
    pub total: u64,
}

/// An open request in the index: what a push needs of it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct OpenRef {
    id: u64,
    head: String,
    base: String,
    /// The head's tip as last seen (40 hex digits).
    tip: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
struct Index {
    /// The next id; ids count from 1.
    next: u64,
    /// Oldest first.
    open: Vec<OpenRef>,
    /// Finished ids, oldest first, at most KEEP_DONE.
    done: Vec<u64>,
}

fn index_key(repo: &str) -> String {
    format!("pulls:{repo}")
}

fn pull_key(repo: &str, id: u64) -> String {
    format!("pull:{repo}:{id}")
}

fn index(repo: &str) -> Index {
    crate::kv::get_json(&index_key(repo)).unwrap_or_default()
}

fn stored(repo: &str, id: u64) -> Option<Pull> {
    crate::kv::get_json(&pull_key(repo, id))
}

fn branch_ref(branch: &str) -> String {
    format!("refs/heads/{branch}")
}

fn tip_of(repo: &str, branch: &str) -> Option<Oid> {
    store::get_ref(repo, &branch_ref(branch))
}

/// A branch name a request can carry: a branch's own name, not a ref's.
fn check_branch(what: &str, branch: &str) -> Result<(), String> {
    if branch.is_empty() || branch.len() > MAX_BRANCH {
        return Err(format!("name the {what} branch in 1 to {MAX_BRANCH} bytes"));
    }
    if branch.starts_with("refs/") {
        return Err(format!("name the {what} branch by its own name, without refs/heads/"));
    }
    if branch.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("the {what} branch's name has a control character in it"));
    }
    Ok(())
}

/// A title or description: text with no control characters but the line
/// breaks and tabs a description may have.
fn check_text(what: &str, text: &str, max: usize, lines: bool) -> Result<(), String> {
    if text.len() > max {
        return Err(format!("the {what} is {} bytes, over the {max} one can be", text.len()));
    }
    let ok = |c: char| !c.is_control() || (lines && matches!(c, '\n' | '\r' | '\t'));
    if !text.chars().all(ok) {
        return Err(format!("the {what} has a control character in it"));
    }
    Ok(())
}

/// What one look at a repo's history has read and may still read: each
/// commit's parents, kept so that the walks from several bases of one
/// push read a commit they share once, and the bounds on what is read
/// (`PUSH_WALK` or `READ_WALK` commits, `WALK_BYTES`). Until 2026-12 each
/// base's walk read its commits afresh, so a hundred requests into a
/// hundred bases over one history read that history a hundred times.
struct Reach {
    parents: BTreeMap<Oid, Vec<Oid>>,
    commits: usize,
    bytes: u64,
}

impl Reach {
    fn within(commits: usize) -> Reach {
        Reach { parents: BTreeMap::new(), commits, bytes: 0 }
    }

    /// The parents of `at`, read off its first lines (none for what is no
    /// commit, or is not held). `None` when it has not been read and the
    /// bounds let no more be.
    fn parents_of(&mut self, at: &Oid) -> Option<&[Oid]> {
        if !self.parents.contains_key(at) {
            if self.commits == 0 || self.bytes >= WALK_BYTES {
                return None;
            }
            self.commits -= 1;
            let stored = store::get_object_stored(at);
            self.bytes += stored.as_ref().map_or(0, |s| s.zlib().len() as u64);
            // A commit's parent lines count as its stored bytes do, and
            // none is read past the bound: a commit of a megabyte of them
            // is a few kilobytes of store.
            let (mut lines, mut within) = (0u64, crate::graph::within(WALK_BYTES.saturating_sub(self.bytes)));
            let read = stored.filter(|s| s.object_type == ObjectType::Commit).map(|s| {
                s.parents_metered(usize::MAX, &mut |n| {
                    lines += n as u64;
                    within(n)
                })
            });
            self.bytes += lines;
            let parents = match read {
                Some(Err(_)) => return None,
                Some(Ok(parents)) => parents.unwrap_or_default(),
                None => Vec::new(),
            };
            self.parents.insert(*at, parents);
        }
        self.parents.get(at).map(Vec::as_slice)
    }
}

/// The commits among `targets` in `from`'s history, `from` itself
/// included: every parent, nearest first, a commit's parents read off its
/// first lines. Each commit read takes from `reach`'s bounds, and one it
/// has read already takes nothing; the second answer is whether the walk
/// ended with its question answered (every target found, or the history
/// read through) rather than at a bound.
fn reached(from: Oid, targets: &BTreeSet<Oid>, reach: &mut Reach) -> (BTreeSet<Oid>, bool) {
    let mut found = BTreeSet::new();
    // The walk reads through `reach`, which keeps each commit's parents
    // for the walks from the push's other bases.
    let mut walk = crate::graph::Ancestors::stored([from], false);
    while let Some(at) = walk.next() {
        if targets.contains(&at) {
            found.insert(at);
        }
        if found.len() == targets.len() {
            return (found, true);
        }
        match reach.parents_of(&at) {
            Some(parents) => walk.queue(parents.iter().copied()),
            None => return (found, false),
        }
    }
    (found, true)
}

/// Is `head` in `base`'s history? None where `budget` did not answer.
fn holds(base: Oid, head: Oid, budget: usize) -> Option<bool> {
    let (found, whole) = reached(base, &[head].into(), &mut Reach::within(budget));
    match (found.contains(&head), whole) {
        (true, _) => Some(true),
        (false, true) => Some(false),
        (false, false) => None,
    }
}

/// Open a request to merge `head` into `base`, by `who` at `now`. The
/// caller has checked that `who` may write to the repo. Returns its id.
pub fn open(repo: &str, who: Principal, head: &str, base: &str, title: &str, description: &str, now: u64) -> Result<u64, String> {
    if who == Principal::anonymous() {
        return Err("sign in first: the anonymous principal cannot open a pull request".into());
    }
    if !store::repo_exists(repo) {
        return Err(format!("no such repo: {repo}"));
    }
    check_branch("head", head)?;
    check_branch("base", base)?;
    if title.trim().is_empty() {
        return Err("give the pull request a title".into());
    }
    check_text("title", title, MAX_TITLE, false)?;
    check_text("description", description, MAX_DESCRIPTION, true)?;
    if head == base {
        return Err("the head and the base are the same branch".into());
    }
    let head_tip = tip_of(repo, head).ok_or_else(|| format!("no such branch: {head}"))?;
    let base_tip = tip_of(repo, base).ok_or_else(|| format!("no such branch: {base}"))?;
    // Where the bound does not answer, the request is taken: a push will
    // mark it, or a writer close it.
    if holds(base_tip, head_tip, READ_WALK) == Some(true) {
        return Err(format!("{base} already holds {head}: there is nothing to merge"));
    }
    let mut ix = index(repo);
    if let Some(dup) = ix.open.iter().find(|o| o.head == head && o.base == base) {
        return Err(format!("pull request {} already asks to merge {head} into {base}", dup.id));
    }
    if ix.open.len() >= MAX_OPEN {
        return Err(format!("{repo} has {MAX_OPEN} pull requests open, as many as a repo holds; close one first"));
    }
    let id = ix.next.max(1);
    ix.next = id + 1;
    let tip = store::oid_hex(&head_tip);
    ix.open.push(OpenRef { id, head: head.to_string(), base: base.to_string(), tip: tip.clone() });
    let pull = Pull {
        id,
        head: head.to_string(),
        base: base.to_string(),
        title: title.to_string(),
        description: description.to_string(),
        author: who,
        opened_ns: now,
        head_at_open: tip,
        state: PullState::Open,
    };
    crate::kv::set_json(&pull_key(repo, id), &pull);
    crate::kv::set_json(&index_key(repo), &ix);
    Ok(id)
}

/// Is `who` the author of the open request `id`? Its author may close it
/// after losing the right to write.
pub fn is_author_of_open(repo: &str, id: u64, who: &Principal) -> bool {
    index(repo).open.iter().any(|o| o.id == id) && stored(repo, id).is_some_and(|p| p.author == *who)
}

/// Move the open request `id` to the finished ones with `state`.
fn finish(repo: &str, ix: &mut Index, id: u64, state: PullState) {
    ix.open.retain(|o| o.id != id);
    if let Some(mut pull) = stored(repo, id) {
        pull.state = state;
        crate::kv::set_json(&pull_key(repo, id), &pull);
        ix.done.push(id);
    }
    while ix.done.len() > KEEP_DONE {
        let old = ix.done.remove(0);
        crate::kv::remove(&pull_key(repo, old));
    }
}

/// Close the open request `id`, by `who` at `now`. The caller has checked
/// that `who` may write to the repo or is the request's author.
pub fn close(repo: &str, id: u64, who: Principal, now: u64) -> Result<(), String> {
    let mut ix = index(repo);
    let Some(o) = ix.open.iter().find(|o| o.id == id) else {
        return Err(match stored(repo, id) {
            Some(_) => format!("pull request {id} is not open"),
            None => format!("no pull request {id} in {repo}"),
        });
    };
    // The index's entry goes with the request, and it alone holds the
    // tip of a head that moved and was then deleted: the record keeps it.
    let head = tip_of(repo, &o.head).map_or_else(|| o.tip.clone(), |t| store::oid_hex(&t));
    finish(repo, &mut ix, id, PullState::Closed { by: who, at_ns: now, head });
    crate::kv::set_json(&index_key(repo), &ix);
    Ok(())
}

/// A push moved `moved` (full ref names) in `repo`: note where the heads
/// of its open requests are now, and mark merged each request whose base
/// has come to hold its head. Bounded by `PUSH_WALK` commits and
/// `WALK_BYTES` of them over every base looked at, a commit the bases
/// share read once; a repo with no open request costs one read.
pub fn pushed(repo: &str, moved: &[String], now: u64) {
    pushed_within(repo, moved, now, PUSH_WALK)
}

fn pushed_within(repo: &str, moved: &[String], now: u64, walk: usize) {
    let mut ix = index(repo);
    if ix.open.is_empty() {
        return;
    }
    let was = ix.clone();
    let touched = |branch: &str| moved.iter().any(|m| *m == branch_ref(branch));
    // The bases to look at, each with the tips looked for from it.
    let mut bases: BTreeMap<String, BTreeSet<Oid>> = BTreeMap::new();
    for o in ix.open.iter_mut().filter(|o| touched(&o.head) || touched(&o.base)) {
        // A deleted head keeps the tip it had: a merge pushed with the
        // branch's deletion, or after it, is still seen.
        if let Some(tip) = tip_of(repo, &o.head) {
            o.tip = store::oid_hex(&tip);
        }
        if let Ok(tip) = store::parse_oid(&o.tip) {
            bases.entry(o.base.clone()).or_default().insert(tip);
        }
    }
    let mut reach = Reach::within(walk);
    let mut merged: Vec<(u64, PullState)> = Vec::new();
    for (base, tips) in &bases {
        let Some(base_tip) = tip_of(repo, base) else { continue };
        let (found, _) = reached(base_tip, tips, &mut reach);
        for o in ix.open.iter().filter(|o| o.base == *base && (touched(&o.head) || touched(&o.base))) {
            if store::parse_oid(&o.tip).is_ok_and(|t| found.contains(&t)) {
                let state = PullState::Merged { commit: store::oid_hex(&base_tip), head: o.tip.clone(), at_ns: now };
                merged.push((o.id, state));
            }
        }
    }
    for (id, state) in merged {
        finish(repo, &mut ix, id, state);
    }
    if ix != was {
        crate::kv::set_json(&index_key(repo), &ix);
    }
}

fn view(repo: &str, pull: Pull, seen: Option<&OpenRef>, walk: Option<usize>) -> PullView {
    let head_tip = tip_of(repo, &pull.head);
    let base_tip = tip_of(repo, &pull.base);
    let head_seen = match (&pull.state, head_tip, seen) {
        (PullState::Merged { head, .. } | PullState::Closed { head, .. }, _, _) => head.clone(),
        (_, Some(tip), _) => store::oid_hex(&tip),
        (_, None, Some(o)) => o.tip.clone(),
        (_, None, None) => pull.head_at_open.clone(),
    };
    let head_in_base = match (&pull.state, walk, base_tip, store::parse_oid(&head_seen)) {
        (PullState::Open, Some(walk), Some(base), Ok(head)) => holds(base, head, walk),
        _ => None,
    };
    PullView {
        pull,
        head_tip: head_tip.as_ref().map(store::oid_hex),
        base_tip: base_tip.as_ref().map(store::oid_hex),
        head_seen,
        head_in_base,
    }
}

/// The request `id` of `repo`, if the repo still keeps it.
pub fn get(repo: &str, id: u64) -> Option<PullView> {
    let ix = index(repo);
    let seen = ix.open.iter().find(|o| o.id == id);
    stored(repo, id).map(|p| view(repo, p, seen, Some(READ_WALK)))
}

/// The open requests of `repo`, or the finished ones it keeps, newest
/// first from position `from`: at most `max`, and at most `LIST_PAGE`.
pub fn list(repo: &str, open: bool, from: u64, max: u32) -> PullPage {
    let ix = index(repo);
    let ids: Vec<u64> = if open { ix.open.iter().map(|o| o.id).collect() } else { ix.done.clone() };
    let total = ids.len() as u64;
    let max = (max as usize).clamp(1, LIST_PAGE);
    let start = from.min(total) as usize;
    let pulls: Vec<PullView> = ids
        .iter()
        .rev()
        .skip(start)
        .take(max)
        .filter_map(|id| stored(repo, *id).map(|p| view(repo, p, ix.open.iter().find(|o| o.id == *id), None)))
        .collect();
    let end = (start + max).min(total as usize) as u64;
    PullPage { pulls, next: (end < total).then_some(end), total }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alice() -> Principal {
        Principal::from_slice(&[1; 29])
    }

    fn bob() -> Principal {
        Principal::from_slice(&[2; 29])
    }

    /// A commit on `parents` whose tree holds one file named `name`; no
    /// ref is moved.
    fn make(name: &str, parents: &[Oid]) -> Oid {
        let blob = store::put_object(ObjectType::Blob, name.as_bytes());
        let mut root = format!("100644 {name}\0").into_bytes();
        root.extend_from_slice(blob.as_slice());
        let tree = store::put_object(ObjectType::Tree, &root);
        let parents: String = parents.iter().map(|p| format!("parent {}\n", store::oid_hex(p))).collect();
        store::put_object(ObjectType::Commit, format!("tree {}\n{parents}\n{name}\n", store::oid_hex(&tree)).as_bytes())
    }

    fn commit(_repo: &str, name: &str, parent: Option<Oid>) -> Oid {
        make(name, parent.as_slice())
    }

    /// A repo with `main` at one commit and `topic` one commit past it.
    fn seed(repo: &str) -> (Oid, Oid) {
        let _ = store::create_repo(repo);
        let root = commit(repo, "root", None);
        let topic = commit(repo, "topic", Some(root));
        store::set_ref(repo, "refs/heads/main", root).unwrap();
        store::set_ref(repo, "refs/heads/topic", topic).unwrap();
        (root, topic)
    }

    fn moved(branches: &[&str]) -> Vec<String> {
        branches.iter().map(|b| branch_ref(b)).collect()
    }

    #[test]
    fn a_request_is_opened_between_two_branches_of_the_repo() {
        let repo = "pulls-open";
        let (_, topic) = seed(repo);
        let id = open(repo, alice(), "topic", "main", "Add the topic", "What it does.\nAnd why.", 7).unwrap();
        assert_eq!(id, 1);
        let v = get(repo, id).unwrap();
        assert_eq!(v.pull.state, PullState::Open);
        assert_eq!((v.pull.author, v.pull.opened_ns), (alice(), 7));
        assert_eq!(v.pull.head_at_open, store::oid_hex(&topic));
        assert_eq!(v.head_tip.as_deref(), Some(store::oid_hex(&topic).as_str()));
        assert_eq!(v.head_in_base, Some(false));
        assert!(get(repo, 2).is_none());
        assert!(get("pulls-open-other", 1).is_none());
    }

    #[test]
    fn what_cannot_be_merged_is_not_opened() {
        let repo = "pulls-refused";
        let (root, _) = seed(repo);
        let o = |head: &str, base: &str, title: &str, d: &str| open(repo, alice(), head, base, title, d, 0);
        assert!(o("topic", "topic", "t", "").unwrap_err().contains("same branch"));
        assert!(o("nope", "main", "t", "").unwrap_err().contains("no such branch: nope"));
        assert!(o("topic", "nope", "t", "").unwrap_err().contains("no such branch: nope"));
        assert!(o("refs/heads/topic", "main", "t", "").unwrap_err().contains("without refs/heads/"));
        assert!(o("", "main", "t", "").is_err());
        assert!(o("topic", "main", "  ", "").unwrap_err().contains("title"));
        assert!(o("topic", "main", &"t".repeat(MAX_TITLE + 1), "").unwrap_err().contains("over the"));
        assert!(o("topic", "main", "a\nb", "").unwrap_err().contains("control character"));
        assert!(o("topic", "main", "t", &"d".repeat(MAX_DESCRIPTION + 1)).unwrap_err().contains("over the"));
        assert!(o("topic", "main", "t", "a\u{7}b").unwrap_err().contains("control character"));
        // The base holds the head already: main into topic, and a branch at
        // main's own tip.
        assert!(o("main", "topic", "t", "").unwrap_err().contains("nothing to merge"));
        store::set_ref(repo, "refs/heads/same", root).unwrap();
        assert!(o("same", "main", "t", "").unwrap_err().contains("nothing to merge"));
        assert!(open(repo, Principal::anonymous(), "topic", "main", "t", "", 0).unwrap_err().contains("sign in"));
        assert!(open("pulls-no-repo", alice(), "topic", "main", "t", "", 0).unwrap_err().contains("no such repo"));
        assert_eq!(list(repo, true, 0, 10).total, 0, "a refusal stores nothing");
        // One open request for a pair; the other way round is another pair.
        let id = o("topic", "main", "t", "").unwrap();
        assert!(o("topic", "main", "again", "").unwrap_err().contains(&format!("pull request {id} already")));
    }

    #[test]
    fn a_push_that_brings_the_head_into_the_base_marks_it_merged() {
        let repo = "pulls-merged";
        let (root, topic) = seed(repo);
        let id = open(repo, alice(), "topic", "main", "t", "", 1).unwrap();
        // A push to another branch, and one that moves main without the
        // head, leave it open.
        pushed(repo, &moved(&["other"]), 2);
        let aside = commit(repo, "aside", Some(root));
        store::set_ref(repo, "refs/heads/main", aside).unwrap();
        pushed(repo, &moved(&["main"]), 3);
        assert_eq!(get(repo, id).unwrap().pull.state, PullState::Open);
        // The merge commit: main's line and the head's.
        let merge = make("merge", &[aside, topic]);
        store::set_ref(repo, "refs/heads/main", merge).unwrap();
        pushed(repo, &moved(&["main"]), 4);
        let v = get(repo, id).unwrap();
        assert_eq!(v.pull.state, PullState::Merged { commit: store::oid_hex(&merge), head: store::oid_hex(&topic), at_ns: 4 });
        assert_eq!(v.head_in_base, None, "a finished request is not walked");
        assert_eq!(list(repo, true, 0, 10).total, 0);
        assert_eq!(list(repo, false, 0, 10).pulls[0].pull.id, id);
        // Merged, the pair can be asked for again once the head moves on.
        let more = commit(repo, "more", Some(topic));
        store::set_ref(repo, "refs/heads/topic", more).unwrap();
        assert_eq!(open(repo, alice(), "topic", "main", "again", "", 5).unwrap(), id + 1);
    }

    #[test]
    fn a_fast_forward_and_a_deleted_head_are_seen_too() {
        let repo = "pulls-ff";
        let (_, topic) = seed(repo);
        let id = open(repo, alice(), "topic", "main", "t", "", 1).unwrap();
        // The head moves on: the request follows it.
        let next = commit(repo, "next", Some(topic));
        store::set_ref(repo, "refs/heads/topic", next).unwrap();
        pushed(repo, &moved(&["topic"]), 2);
        assert_eq!(get(repo, id).unwrap().head_seen, store::oid_hex(&next));
        // The branch is deleted, then main is moved to where it was.
        store::delete_ref(repo, "refs/heads/topic");
        pushed(repo, &moved(&["topic"]), 3);
        let v = get(repo, id).unwrap();
        assert_eq!((v.pull.state.clone(), v.head_tip.clone()), (PullState::Open, None));
        assert_eq!(v.head_seen, store::oid_hex(&next), "the tip it had");
        store::set_ref(repo, "refs/heads/main", next).unwrap();
        pushed(repo, &moved(&["main"]), 4);
        assert!(matches!(get(repo, id).unwrap().pull.state, PullState::Merged { .. }));
    }

    #[test]
    fn one_walk_serves_every_request_into_a_base() {
        let repo = "pulls-many";
        let (root, _) = seed(repo);
        let mut tips = Vec::new();
        for n in 0..5 {
            let tip = commit(repo, &format!("side-{n}"), Some(root));
            store::set_ref(repo, &format!("refs/heads/side-{n}"), tip).unwrap();
            open(repo, alice(), &format!("side-{n}"), "main", "t", "", 1).unwrap();
            tips.push(tip);
        }
        // An octopus of the first three.
        let merge = make("octopus", &[root, tips[0], tips[1], tips[2]]);
        store::set_ref(repo, "refs/heads/main", merge).unwrap();
        pushed(repo, &moved(&["main"]), 2);
        assert_eq!(list(repo, false, 0, 10).total, 3);
        let open_now: Vec<String> = list(repo, true, 0, 10).pulls.into_iter().map(|v| v.pull.head).collect();
        assert_eq!(open_now, ["side-4", "side-3"], "newest first");
    }

    #[test]
    fn past_the_bound_a_request_stays_open_and_a_read_says_what_it_finds() {
        let repo = "pulls-bound";
        let (root, topic) = seed(repo);
        let id = open(repo, alice(), "topic", "main", "t", "", 1).unwrap();
        // main holds the head ten commits back.
        let mut tip = make("merge", &[root, topic]);
        for n in 0..10 {
            tip = commit(repo, &format!("after-{n}"), Some(tip));
        }
        store::set_ref(repo, "refs/heads/main", tip).unwrap();
        pushed_within(repo, &moved(&["main"]), 2, 5);
        let v = get(repo, id).unwrap();
        assert_eq!(v.pull.state, PullState::Open);
        assert_eq!(v.head_in_base, Some(true), "the read's own walk");
        assert_eq!(holds(tip, topic, 5), None, "no answer rather than a wrong one");
        // A later push with room marks it.
        pushed(repo, &moved(&["main"]), 3);
        assert!(matches!(get(repo, id).unwrap().pull.state, PullState::Merged { .. }));
    }

    /// A push that moves several bases over one history reads that
    /// history once, not once a base, and no walk reads more than
    /// `WALK_BYTES` of commits (an audit low, 2026-12: the look runs
    /// after the push's charge, where nothing is metered).
    #[test]
    fn the_bases_of_one_push_share_what_is_read() {
        let repo = "pulls-shared";
        let (root, _) = seed(repo);
        let mut tip = root;
        for n in 0..40 {
            tip = commit(repo, &format!("line-{n}-{}", "x".repeat(300)), Some(tip));
        }
        let mut names = vec!["main".to_string()];
        store::set_ref(repo, "refs/heads/main", tip).unwrap();
        // Ten bases a commit apart on the one line, each with a request
        // whose head no base holds: every walk reads to the root.
        for n in 0..10 {
            let (base, side) = (commit(repo, &format!("base-{n}"), Some(tip)), commit(repo, &format!("side-{n}"), Some(root)));
            store::set_ref(repo, &format!("refs/heads/base-{n}"), base).unwrap();
            store::set_ref(repo, &format!("refs/heads/side-{n}"), side).unwrap();
            open(repo, alice(), &format!("side-{n}"), &format!("base-{n}"), "t", "", 1).unwrap();
            names.push(format!("base-{n}"));
        }
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let before = store::loaded_for_tests();
        let (_, whole) = reached(tip, &[Oid::try_from([9u8; 20].as_slice()).unwrap()].into(), &mut Reach::within(PUSH_WALK));
        let once = store::loaded_for_tests() - before;
        assert!(whole && once > 0);
        let before = store::loaded_for_tests();
        pushed(repo, &moved(&names), 2);
        let all = store::loaded_for_tests() - before;
        assert!(all < 2 * once, "ten bases read {all} bytes, one reads {once}");
        assert_eq!(list(repo, true, 0, 50).total, 10);

        // The bound in bytes: a walk that has read it reads no more, and
        // gives no answer rather than a wrong one.
        let mut reach = Reach::within(PUSH_WALK);
        reach.bytes = WALK_BYTES - 1;
        assert!(reach.parents_of(&tip).is_some(), "the commit that passes the bound is read");
        assert!(reach.bytes >= WALK_BYTES);
        let (found, whole) = reached(tip, &[root].into(), &mut reach);
        assert!(found.is_empty() && !whole);
    }

    #[test]
    fn a_closed_request_keeps_the_head_it_last_had() {
        let repo = "pulls-close-head";
        let (_, topic) = seed(repo);
        let id = open(repo, alice(), "topic", "main", "t", "", 1).unwrap();
        // The head moves, and is then deleted: the index holds its tip.
        let later = commit(repo, "later", Some(topic));
        store::set_ref(repo, "refs/heads/topic", later).unwrap();
        pushed(repo, &moved(&["topic"]), 2);
        store::delete_ref(repo, "refs/heads/topic");
        pushed(repo, &moved(&["topic"]), 3);
        assert_eq!(get(repo, id).unwrap().head_seen, store::oid_hex(&later));
        close(repo, id, alice(), 4).unwrap();
        let v = get(repo, id).unwrap();
        assert_eq!(v.pull.state, PullState::Closed { by: alice(), at_ns: 4, head: store::oid_hex(&later) });
        assert_eq!((v.head_tip, v.head_seen.as_str()), (None, store::oid_hex(&later).as_str()));
        assert_eq!(list(repo, false, 0, 10).pulls[0].head_seen, store::oid_hex(&later));
        // A branch of the same name made afterwards is not this request's.
        store::set_ref(repo, "refs/heads/topic", topic).unwrap();
        assert_eq!(get(repo, id).unwrap().head_seen, store::oid_hex(&later));
    }

    #[test]
    fn a_request_is_closed_once() {
        let repo = "pulls-close";
        seed(repo);
        let id = open(repo, alice(), "topic", "main", "t", "", 1).unwrap();
        assert!(is_author_of_open(repo, id, &alice()));
        assert!(!is_author_of_open(repo, id, &bob()));
        assert!(close(repo, 99, bob(), 2).unwrap_err().contains("no pull request 99"));
        close(repo, id, bob(), 2).unwrap();
        let topic = store::get_ref(repo, "refs/heads/topic").unwrap();
        assert_eq!(get(repo, id).unwrap().pull.state, PullState::Closed { by: bob(), at_ns: 2, head: store::oid_hex(&topic) });
        assert!(close(repo, id, bob(), 3).unwrap_err().contains("not open"));
        assert!(!is_author_of_open(repo, id, &alice()), "closed, it is no longer the author's to close");
        // Closed, the same pair can be opened again, under a new id.
        assert_eq!(open(repo, alice(), "topic", "main", "t", "", 4).unwrap(), id + 1);
        // A push does nothing to a closed one.
        pushed(repo, &moved(&["main", "topic"]), 5);
        assert!(matches!(get(repo, id).unwrap().pull.state, PullState::Closed { .. }));
    }

    #[test]
    fn a_repo_holds_only_so_many() {
        let repo = "pulls-caps";
        let (root, _) = seed(repo);
        for n in 0..MAX_OPEN {
            let tip = commit(repo, &format!("b{n}"), Some(root));
            store::set_ref(repo, &format!("refs/heads/b{n}"), tip).unwrap();
            open(repo, alice(), &format!("b{n}"), "main", "t", "", 1).unwrap();
        }
        assert!(open(repo, alice(), "topic", "main", "t", "", 1).unwrap_err().contains("close one first"));
        // The finished ones kept are the newest KEEP_DONE; ids go on.
        for id in 1..=MAX_OPEN as u64 {
            close(repo, id, alice(), 2).unwrap();
        }
        let mut last = 0;
        for _ in 0..(KEEP_DONE - MAX_OPEN + 5) {
            last = open(repo, alice(), "topic", "main", "t", "", 3).unwrap();
            close(repo, last, alice(), 4).unwrap();
        }
        assert_eq!(last as usize, KEEP_DONE + 5);
        let page = list(repo, false, 0, 1000);
        assert_eq!((page.total as usize, page.pulls.len(), page.next), (KEEP_DONE, LIST_PAGE, Some(LIST_PAGE as u64)));
        assert_eq!(page.pulls[0].pull.id, last);
        assert!(get(repo, 5).is_none(), "the oldest are dropped");
        assert!(get(repo, 6).is_some());
        assert_eq!(crate::kv::keys_with_prefix(&format!("pull:{repo}:")).len(), KEEP_DONE);
        let rest = list(repo, false, page.next.unwrap(), 1000);
        assert_eq!((rest.pulls.len(), rest.next), (KEEP_DONE - LIST_PAGE, None));
        assert!(list(repo, false, 999, 10).pulls.is_empty());
    }

    #[test]
    fn a_repo_without_requests_costs_a_push_nothing_stored() {
        let repo = "pulls-none";
        seed(repo);
        pushed(repo, &moved(&["main"]), 1);
        assert!(crate::kv::get_bytes(&index_key(repo)).is_none());
    }
}
