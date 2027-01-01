//! Where two commits' histories part: their merge base, and the commits
//! each has that the other has not (api.rs, `/compare`).
//!
//! This is what a comparison of a branch with another starts from: what
//! the branch changed is its tree against the merge base's, not against
//! the other branch's tip, which has moved on since; and the commits it
//! would bring are the ones only it reaches.
//!
//! The walk is git's own for a merge base: from both commits at once,
//! newest first by the committer's clock, each commit painted with the
//! sides that reach it, stopping when everything left to visit is behind
//! a common ancestor already found. So two branches that parted a few
//! commits ago cost a few commits, however long the history under them.
//! It is bounded by the commits it loads: past the bound there is no
//! answer rather than a wrong one.
//!
//! Clocks lie, and a walk that stops early trusts them: a commit dated
//! before its ancestors is met late, after they were counted for one side
//! alone or taken for the merge base. Two things are done about it, as
//! git does. The walk goes on for `SLOP` commits past the point where it
//! could stop, and a second pass carries each side's paint, and what lies
//! under a common ancestor, down through every commit that was loaded.
//! What is left is a commit dated before an ancestor, or in the same
//! second as it (a rebase stamps a run of commits with one), more than
//! `SLOP` commits further down than the walk went: there the counts can be over
//! and the merge base an older common ancestor than the newest. Git
//! without its commit graph has the same edge.

use crate::object;
use crate::store::{self, ObjectType, Oid};
use ic_git_types::git_side::{Standing, MAX_STANDINGS};
use std::collections::{BTreeMap, BinaryHeap};

const HEAD: u8 = 1;
const BASE: u8 = 2;
const STALE: u8 = 4;
const RESULT: u8 = 8;
const BOTH: u8 = HEAD | BASE;

/// How many commits the walk visits past the point where every one left
/// is under a common ancestor: what a clock that ran backwards by that
/// many commits cannot hide.
const SLOP: usize = 64;

pub struct Compared {
    /// The newest common ancestor; none for two histories that share
    /// nothing. Where histories crossed and there are several, the one
    /// the walk met first.
    pub merge_base: Option<Oid>,
    /// The commits only `head` reaches, newest first.
    pub ahead: Vec<Oid>,
    /// How many only `base` reaches.
    pub behind: usize,
}

struct Node {
    parents: Vec<Oid>,
    time: u64,
    flags: u8,
    /// How many times it is in the queue.
    queued: usize,
}

/// A commit's parents and its committer's time (0 where there is none to
/// read: a hand-made commit).
fn load(oid: &Oid) -> Result<(Vec<Oid>, u64), String> {
    let (ty, content) = store::get_object_parsed(oid).ok_or("commit object missing")?;
    if ty != ObjectType::Commit {
        return Err(format!("{} is not a commit", store::oid_hex(oid)));
    }
    object::commit_parents_time(&content)
}

/// Compare `head` with `base`, loading at most `cap` commits: `None`
/// where that is not enough to find where they part. The bound counts
/// both sides' commits and the common ones the walk passes on its way;
/// the look past the answer for a lying clock stops at it rather than
/// fails.
pub fn compare(base: &Oid, head: &Oid, cap: usize) -> Result<Option<Compared>, String> {
    let mut nodes: BTreeMap<Oid, Node> = BTreeMap::new();
    // Newest first; the counter keeps the order of equal times that of
    // their being found.
    let mut queue: BinaryHeap<(u64, std::cmp::Reverse<usize>, Oid)> = BinaryHeap::new();
    let mut seq = 0usize;
    let mut results: Vec<Oid> = Vec::new();
    // The entries in the queue whose commit is not behind a common
    // ancestor: the walk has work while there are any.
    let mut live = 0usize;
    // Paint `oid` with `flags` and queue it, if that is news to it.
    macro_rules! paint {
        ($oid:expr, $flags:expr) => {{
            let (oid, flags): (Oid, u8) = ($oid, $flags);
            let full = !nodes.contains_key(&oid) && nodes.len() >= cap;
            // At the bound, a commit under a common ancestor is left
            // unread: it could only have corrected for a clock. Any
            // other is one the answer needs.
            if full && flags & STALE == 0 {
                return Ok(None);
            }
            if !full && !nodes.contains_key(&oid) {
                let (parents, time) = load(&oid)?;
                nodes.insert(oid, Node { parents, time, flags: 0, queued: 0 });
            }
            if let Some(node) = nodes.get_mut(&oid).filter(|n| n.flags & flags != flags) {
                if node.flags & STALE == 0 && flags & STALE != 0 {
                    live -= node.queued;
                }
                node.flags |= flags;
                node.queued += 1;
                if node.flags & STALE == 0 {
                    live += 1;
                }
                seq += 1;
                queue.push((node.time, std::cmp::Reverse(seq), oid));
            }
        }};
    }
    paint!(*head, HEAD);
    paint!(*base, BASE);
    let mut slop = SLOP;
    while let Some((_, _, oid)) = queue.pop() {
        let node = nodes.get_mut(&oid).expect("queued commits are loaded");
        node.queued -= 1;
        if node.flags & STALE == 0 {
            live -= 1;
        }
        let mut down = node.flags & (BOTH | STALE);
        if down & BOTH == BOTH {
            // A candidate, in the order met, unless already known to be
            // under another.
            if node.flags & (RESULT | STALE) == 0 {
                node.flags |= RESULT;
                results.push(oid);
            }
            // What lies under a common ancestor is no newer one.
            down |= STALE;
        }
        for parent in node.parents.clone() {
            paint!(parent, down);
        }
        if live == 0 {
            if slop == 0 {
                break;
            }
            slop -= 1;
        } else {
            slop = SLOP;
        }
    }
    // Each side's paint, and what is under a common ancestor, down to
    // every commit that was loaded.
    for mark in [HEAD, BASE, STALE] {
        let mut stack: Vec<Oid> = nodes
            .iter()
            .filter(|(_, n)| if mark == STALE { n.flags & BOTH == BOTH } else { n.flags & mark != 0 })
            .map(|(oid, _)| *oid)
            .collect();
        while let Some(oid) = stack.pop() {
            for parent in nodes[&oid].parents.clone() {
                if let Some(p) = nodes.get_mut(&parent) {
                    if p.flags & mark == 0 {
                        p.flags |= mark;
                        stack.push(parent);
                    }
                }
            }
        }
    }
    // A common ancestor that no other is above; the newest of several.
    let mut bases: Vec<(u64, Oid)> =
        nodes.iter().filter(|(_, n)| n.flags & BOTH == BOTH && n.flags & STALE == 0).map(|(oid, n)| (n.time, *oid)).collect();
    bases.sort_by(|a, b| b.0.cmp(&a.0));
    let merge_base = results.iter().find(|oid| bases.iter().any(|(_, b)| b == *oid)).copied().or(bases.first().map(|(_, oid)| *oid));
    let mut ahead: Vec<(u64, Oid)> = nodes.iter().filter(|(_, n)| n.flags & BOTH == HEAD).map(|(oid, n)| (n.time, *oid)).collect();
    ahead.sort_by(|a, b| b.0.cmp(&a.0));
    let ahead = order(ahead, &nodes);
    let behind = nodes.values().filter(|n| n.flags & BOTH == BASE).count();
    Ok(Some(Compared { merge_base, ahead, behind }))
}

/// Newest first, and never a commit before one that descends from it,
/// whatever the clocks said: a parent listed above its child is moved
/// below it.
fn order(by_time: Vec<(u64, Oid)>, nodes: &BTreeMap<Oid, Node>) -> Vec<Oid> {
    let listed: BTreeMap<Oid, usize> = by_time.iter().enumerate().map(|(i, (_, oid))| (*oid, i)).collect();
    // How many listed children each commit still waits for.
    let mut waits: BTreeMap<Oid, usize> = listed.keys().map(|oid| (*oid, 0)).collect();
    for oid in listed.keys() {
        for p in &nodes[oid].parents {
            if let Some(w) = waits.get_mut(p) {
                *w += 1;
            }
        }
    }
    let mut ready: BinaryHeap<std::cmp::Reverse<(usize, Oid)>> =
        waits.iter().filter(|(_, w)| **w == 0).map(|(oid, _)| std::cmp::Reverse((listed[oid], *oid))).collect();
    let mut out = Vec::with_capacity(by_time.len());
    while let Some(std::cmp::Reverse((_, oid))) = ready.pop() {
        out.push(oid);
        for p in &nodes[&oid].parents {
            if let Some(w) = waits.get_mut(p) {
                *w -= 1;
                if *w == 0 {
                    ready.push(std::cmp::Reverse((listed[p], *p)));
                }
            }
        }
    }
    out
}

/// The most bytes of stored values one unmetered walk of a history reads,
/// the value that passes it included. A commit's stored value is read
/// whole to reach its parent lines (the store has no read of part of a
/// value), and one may be as large as an object goes (64 MiB of message):
/// 2,000 commits of ordinary size are under a megabyte, and 2,000 of the
/// largest would be more than a message can read. A walk nobody is
/// charged for stops here whatever the commits hold, with no answer.
pub const WALK_BYTES: u64 = 64 << 20;

/// A walk of a history by its parents, nearest first, each object met
/// once: the one walk under every question asked of a history here (is
/// this an ancestor, is this commit the repo's, what do the refs reach,
/// which requests has a push merged). Until 2026-12 each of the six was
/// its own loop, and they had come to differ in what they read (two
/// inflated every commit whole, message and all) and in what bounded
/// them (one counted bytes).
///
/// The walk reads nothing on its own account. `next` gives the next
/// object not met before, and the asker says whether to go on: it has
/// the question (a target, a count of commits, a meter) and so the
/// bounds. A read then reads that object and queues what it leads to: a
/// commit's parents, read off its first lines (`StoredObject::
/// parents_metered`), and, where the walk follows tags, an annotated
/// tag's target, off its first (`StoredObject::tag_target`). Anything
/// else leads nowhere, and neither does what is not held.
///
/// A commit names as many parents as it likes, and a megabyte of parent
/// lines is a few kilobytes of store, so one commit's header is work
/// too. A charged walk reads through the push's meter (`read_metered`);
/// one nobody is charged for (`read`) counts the lines read into
/// `bytes` and reads none past `WALK_BYTES`.
pub struct Ancestors<G> {
    get: G,
    tags: bool,
    queue: std::collections::VecDeque<Oid>,
    seen: std::collections::BTreeSet<Oid>,
    bytes: u64,
    /// The most bytes `read` reads: `WALK_BYTES`, but in a test.
    most: u64,
    /// A read was cut short at the bound: what it would have led to is
    /// not in the walk.
    short: bool,
}

impl Ancestors<fn(&Oid) -> Option<store::StoredObject>> {
    /// A walk of what the store holds.
    pub fn stored(tips: impl IntoIterator<Item = Oid>, tags: bool) -> Self {
        Ancestors::of(tips, tags, store::get_object_stored)
    }
}

impl<G: Fn(&Oid) -> Option<store::StoredObject>> Ancestors<G> {
    /// A walk from `tips` of what `get` holds, following annotated tags
    /// where `tags`.
    pub fn of(tips: impl IntoIterator<Item = Oid>, tags: bool, get: G) -> Self {
        Ancestors { get, tags, queue: tips.into_iter().collect(), seen: Default::default(), bytes: 0, most: WALK_BYTES, short: false }
    }

    /// The next object the walk has not met, nearest first. Nothing is
    /// read for it.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<Oid> {
        while let Some(at) = self.queue.pop_front() {
            if self.seen.insert(at) {
                return Some(at);
            }
        }
        None
    }

    /// Read `at` and queue what it leads to. Its type and the bytes of
    /// its stored value, which was read whole whatever of it was looked
    /// at and is the asker's to report; `None` for one that is not held.
    /// The parent lines read of a commit are reported to `work` as they
    /// are read, and `Err` is `work` stopping the walk.
    pub fn read_metered(&mut self, at: &Oid, work: &mut store::Work) -> Result<Option<(ObjectType, usize)>, String> {
        let Some(stored) = (self.get)(at) else { return Ok(None) };
        let bytes = stored.zlib().len();
        self.bytes += bytes as u64;
        // What is read of the content is work the meter hears of as it
        // is done, and bytes of the walk's own count.
        let mut lines = 0u64;
        let mut metered = |n: usize| {
            lines += n as u64;
            work(n)
        };
        let leads = match stored.object_type {
            ObjectType::Commit => stored.parents_metered(usize::MAX, &mut metered).map(Option::unwrap_or_default),
            ObjectType::Tag if self.tags => stored.tag_target_metered(&mut metered).map(|t| t.into_iter().collect()),
            _ => Ok(Vec::new()),
        };
        self.bytes += lines;
        self.queue.extend(leads?);
        Ok(Some((stored.object_type, bytes)))
    }

    /// `read_metered` for a walk nobody is charged for: it reads no
    /// further than `WALK_BYTES` in all (`within`), stored values and
    /// parent lines. A commit whose lines pass that leads nowhere, and
    /// `bytes` then says the bound is met, which ends the asker's walk.
    pub fn read(&mut self, at: &Oid) -> Option<(ObjectType, usize)> {
        let mut within = within(self.most.saturating_sub(self.bytes));
        self.read_metered(at, &mut within).unwrap_or_else(|_| {
            self.bytes = self.bytes.max(self.most);
            self.short = true;
            None
        })
    }

    /// Was a `read` cut short at the bound? The walk may then end with
    /// history it never queued, and an asker that found nothing has no
    /// answer rather than a no.
    pub fn short(&self) -> bool {
        self.short
    }

    /// Has `read` read all it may? An asker nobody is charged for stops
    /// here.
    pub fn spent(&self) -> bool {
        self.bytes >= self.most
    }

    #[cfg(test)]
    fn reading_at_most(mut self, bytes: u64) -> Self {
        self.most = bytes;
        self
    }

    /// Queue `more`: for an asker that keeps what it has read of a
    /// history across walks (pulls.rs), and reads through that.
    pub fn queue(&mut self, more: impl IntoIterator<Item = Oid>) {
        self.queue.extend(more);
    }

    /// How many objects `next` has given.
    pub fn met(&self) -> usize {
        self.seen.len()
    }

    /// The bytes of stored values `read` has read.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

/// A meter for a read nobody is charged for, which stops it once it is
/// `WALK_SLACK` past `left` bytes: the commit that passes a walk's bound
/// is read, as its stored value already was, unless it is made of parent
/// lines, and then no more than that much of them.
pub fn within(left: u64) -> impl FnMut(usize) -> Result<(), String> {
    let mut spent = 0u64;
    move |n| {
        spent += n as u64;
        match spent > left.saturating_add(WALK_SLACK) {
            true => Err("past the walk's bound".to_string()),
            false => Ok(()),
        }
    }
}

/// How far past its bound one commit's parent lines take a free walk: a
/// commit of a dozen parents is read whole wherever the bound falls.
const WALK_SLACK: u64 = 4 << 10;

/// How many commits `commit_of` loads from a repo's refs before it says
/// no: a ballot is on a commit the repo may come to serve, which is at or
/// near a tip, and a walk of a whole long history is not owed to every
/// caller with a vote. Past it a commit is not found, and the answer is
/// no rather than a guess.
pub const COMMIT_OF_WALK: usize = 20_000;

/// Whether `oid` is a commit of `repo`: a commit object, within reach of
/// one of the repo's refs by parents, among the first `cap` commits met
/// from them (nearest first) and the first `WALK_BYTES` read. The objects
/// are one store for every repo, so holding the object says nothing of
/// whose it is, and a commit no ref of the repo reaches is no commit of
/// it: another repo's, or one a forced push left behind.
pub fn commit_of(repo: &str, oid: &Oid, cap: usize) -> bool {
    if !matches!(store::get_object_stored(oid), Some(o) if o.object_type == ObjectType::Commit) {
        return false;
    }
    // Annotated tags are followed to what they name. This walk runs for
    // the authority's has_commit, which nobody is charged for.
    let mut walk = Ancestors::stored(store::list_refs(repo).into_iter().map(|(_, tip)| tip), true);
    while let Some(at) = walk.next() {
        if at == *oid {
            return true;
        }
        if walk.met() > cap || walk.spent() {
            return false;
        }
        walk.read(&at);
    }
    false
}

/// A commit and its first parents, nearest first: the line the deploy
/// branch's own history runs along, which is where the served commit is
/// looked for (site.rs) and what `standings` measures a depth on.
pub fn first_parents(tip: Oid) -> impl Iterator<Item = Oid> {
    // Each commit's first parent is read off its first two lines
    // (StoredObject::parents_metered): a walk run after a push is charged
    // must not inflate every message it passes, nor every parent line of
    // a commit made of them.
    std::iter::successors(Some(tip), |c| match store::get_object_stored(c) {
        Some(s) if s.object_type == ObjectType::Commit => s.parents_metered(1, &mut |_| Ok(())).ok().flatten().and_then(|p| p.first().copied()),
        _ => None,
    })
}

/// Does `from`'s history meet any of `to`: is one of them `from` or an
/// ancestor of it? Every parent, nearest first, so a commit a few commits
/// back is met after a few; a non-commit ends its branch of the walk, read
/// off the stored type so it is not inflated to learn that. Each commit
/// loaded takes one from `budget`, which walks after it share; `None` when
/// it ran out with no answer, or the walk read `WALK_BYTES`: past a bound
/// there is no answer rather than a wrong one.
pub fn leads_to(from: Oid, to: &std::collections::BTreeSet<Oid>, budget: &mut usize) -> Option<bool> {
    leads_to_in(Ancestors::stored([from], false), to, budget)
}

fn leads_to_in<G: Fn(&Oid) -> Option<store::StoredObject>>(mut walk: Ancestors<G>, to: &std::collections::BTreeSet<Oid>, budget: &mut usize) -> Option<bool> {
    while let Some(at) = walk.next() {
        if to.contains(&at) {
            return Some(true);
        }
        if *budget == 0 || walk.spent() {
            return None;
        }
        *budget -= 1;
        walk.read(&at);
    }
    // A commit whose parents were not all read (the last one's, with
    // nothing queued after it) may have led to one of them.
    (!walk.short()).then_some(false)
}

/// Where each of `keys` stands in `repo` (`GitSide::standings`), a key
/// being the one a commit's ballots are stored under (`mirror::commit_key`).
/// Two walks, each bounded as the question it answers already is: the
/// deploy branch's first parents for as far as the served commit is looked
/// for (`site::APPROVAL_WALK`), and every ref's history for as far as a
/// ballot's commit is (`COMMIT_OF_WALK`). The first runs through what a
/// withdrawn approval falls back to (`site::fallbacks`), its depth the
/// rank there, so the commit the site serves is 0 and every approved one
/// behind it has its own place after it -- what the site stands on stays
/// counted first, whatever line a push draws and however many commits
/// are approved behind it -- and then along the tip's line, its depth
/// counted from the tip, for what is not placed yet.
/// Each walk stops once every key is placed. A key neither walk meets is
/// `Gone`: past `MAX_STANDINGS` in the ask, no commit of the repo, or
/// further back than a ballot is taken on.
pub fn standings(repo: &str, keys: &[String]) -> Vec<Standing> {
    use std::collections::BTreeMap;
    let mut out = vec![Standing::Gone; keys.len()];
    let mut wanted: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, k) in keys.iter().enumerate().take(MAX_STANDINGS) {
        wanted.entry(k.as_str()).or_default().push(i);
    }
    let mut left = wanted.len();
    let place = |oid: &Oid, standing: Standing, left: &mut usize, out: &mut Vec<Standing>| {
        if let Some(at) = wanted.get(crate::mirror::commit_key(oid.as_slice()).as_str()) {
            if out[at[0]] == Standing::Gone {
                *left -= 1;
                for i in at {
                    out[*i] = standing;
                }
            }
        }
    };
    crate::site::fallbacks(repo, |oid, rank| {
        place(&oid, Standing::Deploy(rank), &mut left, &mut out);
        left == 0
    });
    let tip = store::head_target(repo).and_then(|branch| store::get_ref(repo, &branch));
    for (depth, oid) in tip.into_iter().flat_map(first_parents).take(crate::site::APPROVAL_WALK).enumerate() {
        if left == 0 {
            return out;
        }
        place(&oid, Standing::Deploy(depth as u32), &mut left, &mut out);
    }
    let mut walk = Ancestors::stored(store::list_refs(repo).into_iter().map(|(_, tip)| tip), true);
    while left > 0 && walk.met() < COMMIT_OF_WALK && !walk.spent() {
        let Some(at) = walk.next() else { break };
        if matches!(walk.read(&at), Some((ObjectType::Commit, _))) {
            place(&at, Standing::Held, &mut left, &mut out);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one walk under every question: each object once, nearest
    /// first, a tag followed where the asker says so and nowhere else,
    /// and the bytes of every stored value read counted.
    #[test]
    fn a_walk_meets_each_object_once_nearest_first() {
        let root = commit("walk root", &[], 1);
        let left = commit("walk left", &[&root], 2);
        let right = commit("walk right", &[&root], 3);
        let tip = commit("walk tip", &[&left, &right], 4);
        let tag = store::put_object(ObjectType::Tag, format!("object {}\ntype commit\ntag w\n\nw\n", store::oid_hex(&tip)).as_bytes());
        let blob = store::put_object(ObjectType::Blob, b"walk blob");
        let absent = Oid::try_from([0x5au8; 20].as_slice()).unwrap();
        let all = |tags: bool| {
            let mut walk = Ancestors::stored([tag, blob, absent, tip], tags);
            let (mut met, mut bytes) = (Vec::new(), 0u64);
            while let Some(at) = walk.next() {
                met.push(at);
                bytes += walk.read(&at).map_or(0, |(_, b)| b as u64);
            }
            // The stored values read, and the parent lines of the commits.
            assert_eq!(walk.met(), met.len());
            assert!(bytes < walk.bytes() && walk.bytes() < bytes + 1_000, "{} for {bytes} stored", walk.bytes());
            met
        };
        assert_eq!(all(true), [tag, blob, absent, tip, left, right, root], "the diamond's root once");
        assert_eq!(all(false), all(true), "the tag's target is a tip here too");
        let from_tag = |tags: bool| {
            let mut walk = Ancestors::stored([tag], tags);
            std::iter::from_fn(|| {
                let at = walk.next()?;
                walk.read(&at);
                Some(at)
            })
            .count()
        };
        assert_eq!((from_tag(true), from_tag(false)), (5, 1), "a tag leads on where tags are followed");
        // A commit's parent lines are work a charged walk reports as it
        // reads them, and bytes a free one counts toward its bound.
        let lines: String = (0..3_000).map(|_| format!("parent {}\n", store::oid_hex(&root))).collect();
        let wide = store::put_object(ObjectType::Commit, format!("tree {}\n{lines}\nwide\n", store::oid_hex(&store::put_object(ObjectType::Tree, b""))).as_bytes());
        let mut walk = Ancestors::stored([wide], false);
        let (at, mut reported) = (walk.next().unwrap(), 0usize);
        let stopped = walk.read_metered(&at, &mut |n| {
            reported += n;
            match reported > 50_000 {
                true => Err("the meter".to_string()),
                false => Ok(()),
            }
        });
        assert_eq!(stopped, Err("the meter".to_string()), "stopped part-way through one commit's parents");
        let mut walk = Ancestors::stored([wide], false);
        let at = walk.next().unwrap();
        let (_, stored) = walk.read(&at).unwrap();
        assert!(walk.bytes() >= (stored + lines.len()) as u64, "{} counted for {} of lines", walk.bytes(), lines.len());
        assert_eq!((walk.next(), walk.next()), (Some(root), None));
        // A free walk reads no further than its bound, and a commit cut
        // short there, with nothing queued after it, is not a no: its
        // parents were never looked through.
        let to = std::collections::BTreeSet::from([root]);
        assert_eq!(leads_to(wide, &to, &mut 10), Some(true));
        let mut walk = Ancestors::stored([wide], false).reading_at_most(20_000);
        let at = walk.next().unwrap();
        assert!(walk.read(&at).is_none() && walk.short() && walk.spent() && walk.next().is_none());
        assert!(walk.bytes() < 40_000, "{} read past a bound of 20,000", walk.bytes());
        assert_eq!(leads_to_in(Ancestors::stored([wide], false).reading_at_most(20_000), &to, &mut 10), None);
        let elsewhere = std::collections::BTreeSet::from([tag]);
        assert_eq!(leads_to(wide, &elsewhere, &mut 10), Some(false), "read through, and not there");

        // An asker that reads for itself queues what it found.
        let mut walk = Ancestors::stored([tip], false);
        assert_eq!(walk.next(), Some(tip));
        walk.queue([root, tip]);
        assert_eq!((walk.next(), walk.next(), walk.bytes()), (Some(root), None, 0));
    }

    /// Where a commit with ballots stands: on the deploy branch by its
    /// depth along first parents, elsewhere in the repo, or nowhere. A
    /// merge's second parent is off the line, and a key asked twice is
    /// answered twice.
    #[test]
    fn standings_place_a_commit_on_the_deploy_branch_off_it_or_nowhere() {
        store::create_repo("stand").unwrap();
        store::create_repo("stand-other").unwrap();
        let main = store::head_target("stand").unwrap();
        let a = commit("stand-a", &[], 1);
        let side = commit("stand-side", &[&a], 2);
        let merged = commit("stand-merged", &[&a], 2);
        let b = commit("stand-b", &[&a, &merged], 3);
        let c = commit("stand-c", &[&b], 4);
        let gone = commit("stand-gone", &[&a], 5);
        let theirs = commit("stand-theirs", &[], 6);
        store::set_ref("stand", &main, c).unwrap();
        store::set_ref("stand", "refs/heads/side", side).unwrap();
        store::set_ref("stand-other", "refs/heads/main", theirs).unwrap();
        let key = |o: &Oid| crate::mirror::commit_key(o.as_slice());
        let asked = [key(&c), key(&a), key(&side), key(&merged), key(&gone), key(&theirs), key(&a), "commit:nonsense".to_string()];
        assert_eq!(
            standings("stand", &asked),
            [
                Standing::Deploy(0),
                Standing::Deploy(2),
                Standing::Held,
                Standing::Held,
                Standing::Gone,
                Standing::Gone,
                Standing::Deploy(2),
                Standing::Gone
            ]
        );
        // The side branch deleted: its commit is no commit of the repo.
        store::delete_ref("stand", "refs/heads/side");
        assert_eq!(standings("stand", &[key(&side)]), [Standing::Gone]);
        assert!(standings("stand-none", &asked).iter().all(|s| *s == Standing::Gone));
    }

    /// A commit of `parents` at `time`; `tag` tells two apart.
    fn commit(tag: &str, parents: &[&Oid], time: u64) -> Oid {
        let tree = store::put_object(ObjectType::Tree, b"");
        let mut c = format!("tree {}\n", store::oid_hex(&tree));
        for p in parents {
            c.push_str(&format!("parent {}\n", store::oid_hex(p)));
        }
        c.push_str(&format!("author a <a@a> {time} +0000\ncommitter a <a@a> {time} +0000\n\n{tag}\n"));
        store::put_object(ObjectType::Commit, c.as_bytes())
    }

    /// Whether a history meets a commit: by any parent, the second of a
    /// merge included; never a descendant; past the bound, no answer; and
    /// the bound shared by the walks that draw on it.
    #[test]
    fn leads_to_follows_every_parent_and_stops_at_the_bound() {
        let a = commit("reach-a", &[], 1);
        let b = commit("reach-b", &[&a], 2);
        let side = commit("reach-side", &[&a], 2);
        let m = commit("reach-m", &[&b, &side], 3);
        let set = |c: &Oid| std::collections::BTreeSet::from([*c]);
        let walk = |from: Oid, to: &Oid, mut budget: usize| leads_to(from, &set(to), &mut budget);
        assert_eq!(walk(m, &m, 0), Some(true), "a commit holds itself, for nothing");
        assert_eq!(walk(m, &side, 10), Some(true), "through the second parent");
        assert_eq!(walk(m, &a, 10), Some(true));
        assert_eq!(walk(a, &m, 10), Some(false), "never forward");
        assert_eq!(walk(b, &side, 10), Some(false), "nor aside");
        assert_eq!(walk(m, &a, 1), None, "past the bound");
        let mut budget = 3;
        assert_eq!(leads_to(m, &std::collections::BTreeSet::from([a, side]), &mut budget), Some(true));
        assert_eq!(budget, 1, "m and b loaded; side is met, and ends the walk");
        assert_eq!(leads_to(m, &set(&a), &mut budget), None, "what is left is all a later walk has");
    }

    fn cmp(base: &Oid, head: &Oid) -> Compared {
        compare(base, head, 1000).unwrap().expect("within the bound")
    }

    /// A commit is a repo's when one of the repo's refs reaches it: not
    /// for being held, which every repo's objects are, and not past the
    /// bound.
    #[test]
    fn a_commit_is_a_repos_by_its_refs() {
        store::create_repo("of-a").unwrap();
        store::create_repo("of-b").unwrap();
        let a1 = commit("of a1", &[], 10);
        let a2 = commit("of a2", &[&a1], 20);
        let side = commit("of side", &[&a1], 25);
        let a3 = commit("of a3", &[&a2, &side], 30);
        let b1 = commit("of b1", &[], 10);
        store::set_ref("of-a", "refs/heads/main", a3).unwrap();
        store::set_ref("of-b", "refs/heads/main", b1).unwrap();
        for c in [&a3, &a2, &side, &a1] {
            assert!(commit_of("of-a", c, 100));
            assert!(!commit_of("of-b", c, 100), "held, and another repo's");
        }
        assert!(commit_of("of-b", &b1, 100) && !commit_of("of-a", &b1, 100));
        assert!(!commit_of("of-none", &a3, 100), "a repo with no refs has no commits");
        // What is no commit is no repo's, though a commit names it.
        let tree = store::put_object(ObjectType::Tree, b"");
        let blob = store::put_object(ObjectType::Blob, b"of a blob");
        assert!(!commit_of("of-a", &tree, 100) && !commit_of("of-a", &blob, 100));
        let absent = store::parse_oid("00000000000000000000000000000000000000aa").unwrap();
        assert!(!commit_of("of-a", &absent, 100));
        // Any ref will do, and an annotated tag is followed to its commit.
        let lone = commit("of lone", &[], 5);
        assert!(!commit_of("of-a", &lone, 100));
        let tag = store::put_object(ObjectType::Tag, format!("object {}\ntype commit\ntag v1\n\nv1\n", store::oid_hex(&lone)).as_bytes());
        store::set_ref("of-a", "refs/tags/v1", tag).unwrap();
        assert!(commit_of("of-a", &lone, 100));
        assert!(!commit_of("of-a", &tag, 100), "the tag itself is no commit");
        // A commit a moved ref left behind is the repo's no longer.
        store::set_ref("of-a", "refs/heads/main", a2).unwrap();
        assert!(commit_of("of-a", &a1, 100) && !commit_of("of-a", &a3, 100) && !commit_of("of-a", &side, 100));
        // The bound: nearest first, and past it no.
        store::set_ref("of-a", "refs/heads/main", a3).unwrap();
        store::delete_ref("of-a", "refs/tags/v1");
        assert!(commit_of("of-a", &a3, 1));
        assert!(commit_of("of-a", &a2, 2) && commit_of("of-a", &side, 2));
        assert!(!commit_of("of-a", &a1, 2));
        assert!(commit_of("of-a", &a1, 3));
    }

    #[test]
    fn a_branch_off_main_is_compared_from_where_it_left() {
        // a - b - c - d      main
        //      \
        //       x - y        branch
        let a = commit("a", &[], 10);
        let b = commit("b", &[&a], 20);
        let c = commit("c", &[&b], 30);
        let d = commit("d", &[&c], 40);
        let x = commit("x", &[&b], 35);
        let y = commit("y", &[&x], 45);
        let r = cmp(&d, &y);
        assert_eq!(r.merge_base, Some(b));
        assert_eq!(r.ahead, [y, x]);
        assert_eq!(r.behind, 2);
        // The other way round.
        let r = cmp(&y, &d);
        assert_eq!(r.merge_base, Some(b));
        assert_eq!(r.ahead, [d, c]);
        assert_eq!(r.behind, 2);
        // A commit with itself; with its ancestor; with its descendant.
        let r = cmp(&d, &d);
        assert_eq!((r.merge_base, r.ahead.len(), r.behind), (Some(d), 0, 0));
        let r = cmp(&b, &d);
        assert_eq!((r.merge_base, r.ahead.clone(), r.behind), (Some(b), vec![d, c], 0));
        let r = cmp(&d, &b);
        assert_eq!((r.merge_base, r.ahead.len(), r.behind), (Some(b), 0, 2));
    }

    #[test]
    fn two_histories_that_share_nothing_have_no_merge_base() {
        let a = commit("one", &[], 10);
        let b = commit("one-b", &[&a], 20);
        let z = commit("other", &[], 15);
        let r = cmp(&b, &z);
        assert_eq!(r.merge_base, None);
        assert_eq!(r.ahead, [z]);
        assert_eq!(r.behind, 2);
    }

    #[test]
    fn a_branch_that_merged_main_in_is_compared_from_the_merge() {
        // a - b - c ----- e   main
        //      \    \
        //       x --- m - y   branch (m merges c)
        let a = commit("a", &[], 10);
        let b = commit("b", &[&a], 20);
        let c = commit("c", &[&b], 30);
        let e = commit("e", &[&c], 60);
        let x = commit("x", &[&b], 25);
        let m = commit("m", &[&x, &c], 40);
        let y = commit("y", &[&m], 50);
        let r = cmp(&e, &y);
        assert_eq!(r.merge_base, Some(c));
        assert_eq!(r.ahead, [y, m, x]);
        assert_eq!(r.behind, 1);
    }

    #[test]
    fn a_clock_that_ran_backwards_does_not_change_the_answer() {
        // The same shape as the first test, with b dated after everything
        // and x before everything: the walk meets them out of order.
        let a = commit("a", &[], 10);
        let b = commit("b late", &[&a], 900);
        let c = commit("c", &[&b], 30);
        let d = commit("d", &[&c], 40);
        let x = commit("x early", &[&b], 1);
        let y = commit("y", &[&x], 45);
        let r = cmp(&d, &y);
        assert_eq!(r.merge_base, Some(b));
        // Newest first, but never a parent above its child.
        assert_eq!(r.ahead, [y, x]);
        assert_eq!(r.behind, 2);
        // A parent dated after its child, both on the branch.
        let p = commit("p late", &[&b], 800);
        let q = commit("q early", &[&p], 5);
        let r = cmp(&d, &q);
        assert_eq!(r.merge_base, Some(b));
        assert_eq!(r.ahead, [q, p]);
    }

    #[test]
    fn a_common_ancestor_dated_after_the_merge_base_is_not_taken_for_it() {
        // head and base both merge c2 and c1; c1 is the newer history
        // (c1 -> m -> c2) and is dated long before c2, which the walk
        // therefore meets first.
        let c2 = commit("c2", &[], 50);
        let m = commit("m", &[&c2], 4);
        let c1 = commit("c1", &[&m], 5);
        let h = commit("h", &[&c2, &c1], 100);
        let b = commit("b", &[&c2, &c1], 90);
        let r = cmp(&b, &h);
        assert_eq!(r.merge_base, Some(c1));
        assert_eq!((r.ahead, r.behind), (vec![h], 1));
    }

    #[test]
    fn commits_reached_late_through_older_dated_ones_are_not_counted_ahead() {
        // h merges y and c; base is on c; and c, dated before everything,
        // leads down to y through q and q2: y and z are common, though
        // the walk meets them long before it meets c.
        let z = commit("z", &[], 70);
        let y = commit("y", &[&z], 80);
        let q2 = commit("q2", &[&y], 8);
        let q = commit("q", &[&q2], 9);
        let c = commit("c", &[&q], 10);
        let h = commit("h", &[&y, &c], 100);
        let b = commit("b", &[&c], 95);
        let r = cmp(&b, &h);
        assert_eq!(r.merge_base, Some(c));
        assert_eq!((r.ahead, r.behind), (vec![h], 1));
    }

    #[test]
    fn the_walk_stops_near_where_they_part_and_past_its_bound_gives_no_answer() {
        // A long history, and two tips a commit each off its end.
        let mut tip = commit("root", &[], 1);
        for i in 0..200u64 {
            tip = commit(&format!("n{i}"), &[&tip], 10 + i);
        }
        let left = commit("left", &[&tip], 500);
        let right = commit("right", &[&tip], 501);
        // Three commits decide it, and the walk looks SLOP further for a
        // clock that ran backwards: the rest of the 200 are never read.
        let r = compare(&left, &right, SLOP + 8).unwrap().expect("near the tips");
        assert_eq!((r.merge_base, r.ahead, r.behind), (Some(tip), vec![right], 1));
        // The root against a tip is the whole history.
        let root_side = commit("lonely", &[], 2);
        assert!(compare(&root_side, &right, 50).unwrap().is_none());
        // A bound reached only while looking past the answer does not
        // take the answer away: three commits decide this one.
        let r = compare(&left, &right, 3).unwrap().expect("decided within the bound");
        assert_eq!((r.merge_base, r.ahead, r.behind), (Some(tip), vec![right], 1));
        assert!(compare(&left, &right, 2).unwrap().is_none());
        // Something that is no commit is an error.
        let blob = store::put_object(ObjectType::Blob, b"x");
        assert!(compare(&blob, &right, 50).is_err());
    }
}
