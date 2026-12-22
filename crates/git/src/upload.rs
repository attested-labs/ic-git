//! Uploads past a push's size (docs/LARGE_SITES.md, section 3): a history
//! of any size taken in over many requests, and then an ordinary push.
//!
//! A push is one request, at most 2 MiB at the gateway, and its pack is
//! read in one message. A history larger than that comes in as its
//! objects, each whole (no delta), over as many requests as it takes; the
//! ref then moves by a push of nothing, with every check a push has.
//!
//! Every request here is a receive-pack request to the repo, so it is
//! taken in, authorized, held, metered and charged as a push is (the
//! ingress filter, the token, the freeze, the payer's cover, the read's
//! instructions): what this module adds is what the request asks for.
//!
//! - **A batch** is a push with no commands: a pack of objects, read and
//!   stored as any push's pack is (receive.rs), with no ref moved. Its
//!   objects are in the store at once, as those of a push whose commands
//!   are refused are.
//! - **`ic-have`** asks which of up to `HAVE_MAX` objects the store lacks:
//!   how a client resumes, sending only those.
//! - **`ic-part`** carries part of one object too large for a request: its
//!   content, in order. The parts are held here until the last, which is
//!   hashed against the object's id and stored (`stored_value_fast`).
//! - **`ic-stage`** asks that a tip be shown whole: every object it
//!   reaches, in the store. The walk goes as far as a step of its message
//!   allows (`STAGE_STEP`) and on from there at the next request. A tip
//!   shown whole is staged: offered to the repo's writers as a `.have` in
//!   the push advertisement (smart_http.rs), so git sends nothing it
//!   reaches, and taken by the push's connectivity check as history it
//!   may stop at (receive.rs `Walk::connected`). The ref still moves only
//!   by a push.
//!
//! A part, a walk and a staged tip are heap state: an upgrade drops them,
//! and a client stages again and resends the parts of an object not yet
//! stored. Each is bounded: what parts may hold (`PARTS_PER_REPO`,
//! `PARTS_HELD`), how many walks and how much they hold (`WALKS`,
//! `WALK_OBJECTS`), how many tips are staged (`STAGED_PER_REPO`), and for
//! how long any of them is kept (`IDLE_NS`, `STAGED_NS`).
//!
//! A repo that requires signed pushes, or a token bound to a key, takes
//! none of these: a push certificate signs commands, and these have none
//! (signed_push.rs refuses an unsigned request before it is read).

use crate::object;
use crate::pack;
use crate::smart_http::{pkt_line, FLUSH_PKT};
use crate::store::{self, ObjectType, Oid};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

/// The most objects one `ic-have` asks about: 1 MB of ids, and one
/// presence probe of the store each.
pub const HAVE_MAX: usize = 50_000;

/// The most bytes of parts one repo's uploads may hold at a time: one
/// object of the largest size a pack may carry.
pub const PARTS_PER_REPO: u64 = pack::MAX_OBJECT;

/// The most bytes of parts all repos' uploads may hold at a time.
pub const PARTS_HELD: u64 = 256 << 20;

/// How long a part, or a walk, is kept since its last request.
pub const IDLE_NS: u64 = 3_600 * 1_000_000_000;

/// How long a tip stays staged: time enough to push it.
pub const STAGED_NS: u64 = 24 * 3_600 * 1_000_000_000;

/// The most tips one repo may have staged at a time.
pub const STAGED_PER_REPO: usize = 8;

/// The most walks in progress, all repos together.
pub const WALKS: usize = 8;

/// The most objects all walks in progress may hold as seen: about 60
/// bytes of heap each.
pub const WALK_OBJECTS: usize = 4_000_000;

/// How far one `ic-stage` walks: an instruction count of its message, with
/// room left under the read's own bound (pack::MAX_READ_INSTRUCTIONS) for
/// the tree in hand, which is walked whole once begun.
pub const STAGE_STEP: u64 = 20_000_000_000;

/// The most missing objects a walk names before it stops: the client
/// sends them and stages again.
pub const MISSING_LIST: usize = 1_000;

/// What a request asks, read off its first pkt-line.
#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    /// `ic-have`, the ids in its payload (20 bytes each).
    Have,
    /// `ic-part <oid> <type> <size> <offset>`, the content from `offset`
    /// in its payload.
    Part { oid: Oid, object_type: ObjectType, size: u64, offset: u64 },
    /// `ic-stage <tip>`.
    Stage { tip: Oid },
}

/// The op a request's first pkt-line names, if it names one: `None` for a
/// line that is not one of these (a command, or a push certificate).
pub fn parse_op(line: &[u8]) -> Option<Result<Op, String>> {
    let line = std::str::from_utf8(line).ok()?.trim_end_matches('\n');
    let mut words = line.split(' ');
    let op = match words.next()? {
        "ic-have" => Ok(Op::Have),
        "ic-part" => (|| {
            let mut next = || words.next().ok_or("ic-part <oid> <type> <size> <offset>");
            let oid = store::parse_oid(next()?)?;
            let object_type = ObjectType::parse(next()?).map_err(|_| "ic-part: the type is blob, tree, commit or tag")?;
            let size = next()?.parse::<u64>().map_err(|_| "ic-part: the size is a number")?;
            let offset = next()?.parse::<u64>().map_err(|_| "ic-part: the offset is a number")?;
            Ok(Op::Part { oid, object_type, size, offset })
        })(),
        "ic-stage" => words
            .next()
            .ok_or_else(|| "ic-stage <tip>".to_string())
            .and_then(store::parse_oid)
            .map(|tip| Op::Stage { tip }),
        _ => return None,
    };
    Some(op.and_then(|op| match words.next() {
        Some(_) => Err("a request of uploads has nothing after its fields".to_string()),
        None => Ok(op),
    }))
}

/// One object's parts as held so far.
struct Held {
    object_type: ObjectType,
    size: u64,
    bytes: Vec<u8>,
    at_ns: u64,
    /// Counts the parts taken, so a part read against one state is not
    /// applied to another (`handle`).
    generation: u64,
}

/// A walk of a tip's objects (`ic-stage`), as far as it has come.
#[derive(Clone, Default)]
pub struct Walk {
    queue: Vec<Oid>,
    seen: BTreeSet<Oid>,
    missing: Vec<Oid>,
    at_ns: u64,
    generation: u64,
}

#[derive(Default)]
struct State {
    parts: BTreeMap<(String, Oid), Held>,
    walks: BTreeMap<(String, Oid), Walk>,
    staged: BTreeMap<String, BTreeMap<Oid, u64>>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    /// Natively (tests): how many objects a step of a walk takes.
    static STEP_OBJECTS: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

#[cfg(not(target_arch = "wasm32"))]
pub fn set_step_objects_for_tests(n: usize) {
    STEP_OBJECTS.with(|s| s.set(n));
}

/// Drop what has not been asked for since its time.
fn sweep(s: &mut State, now: u64) {
    s.parts.retain(|_, h| now.saturating_sub(h.at_ns) < IDLE_NS);
    s.walks.retain(|_, w| now.saturating_sub(w.at_ns) < IDLE_NS);
    for tips in s.staged.values_mut() {
        tips.retain(|_, at| now.saturating_sub(*at) < STAGED_NS);
    }
    s.staged.retain(|_, tips| !tips.is_empty());
}

/// The tips staged for the repo: offered as `.have` to its writers, and
/// history its pushes' connectivity checks may stop at.
pub fn staged_tips(repo: &str) -> Vec<Oid> {
    let now = crate::clock::now_ns();
    STATE.with(|s| {
        s.borrow()
            .staged
            .get(repo)
            .map(|tips| tips.iter().filter(|(_, at)| now.saturating_sub(**at) < STAGED_NS).map(|(t, _)| *t).collect())
            .unwrap_or_default()
    })
}

/// A push set refs to these: a tip staged among them has landed, and is
/// staged no more.
pub fn landed(repo: &str, set: &[Oid]) {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        if let Some(tips) = s.staged.get_mut(repo) {
            for oid in set {
                tips.remove(oid);
            }
            if tips.is_empty() {
                s.staged.remove(repo);
            }
        }
    });
}

/// What a request asked, read and measured, to be applied once it is
/// charged (`handle`).
pub enum Done {
    Have { asked: usize, lacking: Vec<u8> },
    Part { repo_key: (String, Oid), object_type: ObjectType, size: u64, offset: u64, payload: Vec<u8>, generation: u64, stored: Option<Vec<u8>>, already: bool },
    Stage { key: (String, Oid), walk: Walk, from: Option<u64>, staged: bool },
}

impl Done {
    /// What storing this adds to the store beyond the request's own bytes,
    /// which the push's charge counts already (receive::billed_bytes): an
    /// object's stored value, less the parts before its last, which their
    /// own requests were charged for.
    pub fn stored_bytes(&self) -> u64 {
        match self {
            Done::Part { stored: Some(value), offset, .. } => (value.len() as u64).saturating_sub(*offset),
            _ => 0,
        }
    }
}

/// Read and measure what a request asks (receive::prepare), changing
/// nothing: `handle` applies it once it is charged.
pub fn prepare(repo: &str, op: &Op, payload: &[u8], meter: &mut pack::Meter) -> Result<Done, String> {
    let now = crate::clock::now_ns();
    STATE.with(|s| sweep(&mut s.borrow_mut(), now));
    match op {
        Op::Have => have(payload, meter),
        Op::Part { oid, object_type, size, offset } => part(repo, *oid, *object_type, *size, *offset, payload, meter),
        Op::Stage { tip } => {
            if !payload.is_empty() {
                return Err("ic-stage carries nothing after its line".to_string());
            }
            stage(repo, *tip, meter)
        }
    }
}

fn have(payload: &[u8], meter: &mut pack::Meter) -> Result<Done, String> {
    if !payload.len().is_multiple_of(20) {
        return Err("ic-have: the ids are 20 bytes each".to_string());
    }
    let asked = payload.len() / 20;
    if asked > HAVE_MAX {
        return Err(format!("ic-have: at most {HAVE_MAX} ids a request"));
    }
    let mut lacking = vec![0u8; asked.div_ceil(8)];
    for (i, id) in payload.chunks(20).enumerate() {
        meter.work(20, 0)?;
        let oid = Oid::try_from(id).expect("20 bytes");
        if !store::has_object(&oid) {
            lacking[i / 8] |= 1 << (i % 8);
        }
    }
    Ok(Done::Have { asked, lacking })
}

#[allow(clippy::too_many_arguments)]
fn part(repo: &str, oid: Oid, object_type: ObjectType, size: u64, offset: u64, payload: &[u8], meter: &mut pack::Meter) -> Result<Done, String> {
    let hex = store::oid_hex(&oid);
    if size > pack::MAX_OBJECT {
        return Err(format!("ic-part {hex}: an object of {size} bytes; the most is {}", pack::MAX_OBJECT));
    }
    let end = offset.checked_add(payload.len() as u64).filter(|e| *e <= size).ok_or_else(|| format!("ic-part {hex}: the part ends past the object's {size} bytes"))?;
    if payload.is_empty() && size > 0 {
        return Err(format!("ic-part {hex}: a part carries content"));
    }
    let key = (repo.to_string(), oid);
    let repo_key = key.clone();
    if store::has_object(&oid) {
        return Ok(Done::Part { repo_key, object_type, size, offset, payload: Vec::new(), generation: 0, stored: None, already: true });
    }
    // The parts before this one, as held: a first part starts the object
    // afresh, a later one follows on from the last. Their bytes are read
    // only for the last part, which hashes the whole.
    let last = end == size;
    let (before, generation) = STATE.with(|s| -> Result<(Vec<u8>, u64), String> {
        let s = s.borrow();
        let held_here = s.parts.get(&key);
        let generation = held_here.map_or(0, |h| h.generation);
        let before = match (offset, held_here) {
            (0, _) => Vec::new(),
            (_, Some(h)) if h.object_type == object_type && h.size == size && h.bytes.len() as u64 == offset => match last {
                true => h.bytes.clone(),
                false => Vec::new(),
            },
            (_, Some(h)) => return Err(format!("ic-part {hex}: held {} bytes, not {offset}", h.bytes.len())),
            (_, None) => return Err(format!("ic-part {hex}: held 0 bytes, not {offset}")),
        };
        room(&s.parts, repo, &oid, end)?;
        Ok((before, generation))
    })?;
    meter.work(payload.len(), 0)?;
    let stored = if last {
        // The last part: the whole content, hashed against the id it was
        // sent under, and deflated as the store keeps it.
        let mut content = before;
        content.extend_from_slice(payload);
        let mut work = |n: usize| meter.work(n, 0);
        let got = store::oid_of_metered(object_type, &content, &mut work)?;
        if got != oid {
            return Err(format!("ic-part {hex}: the content's id is {}", store::oid_hex(&got)));
        }
        if object_type == ObjectType::Commit {
            ic_git_types::commit::parse(&content).map_err(|e| format!("commit {hex}: {e}"))?;
        }
        Some(store::stored_value_fast_metered(object_type, &content, &mut work)?)
    } else {
        None
    };
    Ok(Done::Part { repo_key, object_type, size, offset, payload: payload.to_vec(), generation, stored, already: false })
}

/// Whether an object's parts may come to `end` bytes beside what the
/// other objects' parts hold, the repo's and the canister's. Asked when a
/// part is read and again when it is applied: the charge between them is
/// awaited, and other parts may take the room meanwhile.
fn room(parts: &BTreeMap<(String, Oid), Held>, repo: &str, oid: &Oid, end: u64) -> Result<(), String> {
    let hex = store::oid_hex(oid);
    let held_by = |of: Option<&str>| -> u64 {
        parts
            .iter()
            .filter(|((r, o), _)| !(r == repo && o == oid) && of.is_none_or(|of| r == of))
            .map(|(_, h)| h.bytes.len() as u64)
            .sum()
    };
    if held_by(Some(repo)) + end > PARTS_PER_REPO {
        return Err(format!("ic-part {hex}: the repo's uploads would hold more than {PARTS_PER_REPO} bytes of parts; send one object's parts at a time"));
    }
    if held_by(None) + end > PARTS_HELD {
        return Err(format!("ic-part {hex}: the canister holds {PARTS_HELD} bytes of parts already; try again within the hour"));
    }
    Ok(())
}

fn stage(repo: &str, tip: Oid, meter: &mut pack::Meter) -> Result<Done, String> {
    let key = (repo.to_string(), tip);
    if staged_tips(repo).contains(&tip) {
        return Ok(Done::Stage { key, walk: Walk::default(), from: None, staged: true });
    }
    let (existing, walks, held_objects) = STATE.with(|s| {
        let s = s.borrow();
        (s.walks.get(&key).cloned(), s.walks.len(), s.walks.values().map(|w| w.seen.len()).sum::<usize>())
    });
    let from = existing.as_ref().map(|w| w.generation);
    let mut walk = match existing {
        Some(w) => w,
        None => {
            if walks >= WALKS {
                return Err(format!("ic-stage: {WALKS} walks are in progress; stage again within the hour"));
            }
            // Where the walk may stop: the history the repo's refs and its
            // staged tips reach, which was whole when each was set (as a
            // push's check stops there, receive.rs `Walk::connected`).
            let tips: Vec<Oid> = store::list_refs(repo).into_iter().map(|(_, o)| o).chain(staged_tips(repo)).collect();
            let mut work = |n: usize| meter.work(n, 0);
            let seen = pack::history_in(pack::Objects::STORE, &tips, &mut work)?.into_keys().collect();
            Walk { queue: vec![tip], seen, ..Walk::default() }
        }
    };
    let others = held_objects - from.map_or(0, |_| walk.seen.len());
    // What the last step found missing, sent since (or not): first.
    let missing = std::mem::take(&mut walk.missing);
    walk.queue.extend(missing);
    // Natively (tests) a step ends at a number of objects read.
    #[cfg(not(target_arch = "wasm32"))]
    let (limit, mut taken) = (STEP_OBJECTS.with(|s| s.get()), 0usize);
    while let Some(oid) = walk.queue.pop() {
        #[cfg(not(target_arch = "wasm32"))]
        let spent = taken >= limit;
        #[cfg(target_arch = "wasm32")]
        let spent = meter.instructions() >= STAGE_STEP;
        if spent || walk.missing.len() >= MISSING_LIST {
            walk.queue.push(oid);
            break;
        }
        if walk.seen.contains(&oid) {
            continue;
        }
        if others + walk.seen.len() >= WALK_OBJECTS {
            return Err(format!("ic-stage: the walks in progress hold {WALK_OBJECTS} objects; stage again within the hour"));
        }
        meter.work(0, 0)?;
        let Some(stored) = store::get_object_stored(&oid) else {
            if !walk.missing.contains(&oid) {
                walk.missing.push(oid);
            }
            continue;
        };
        #[cfg(not(target_arch = "wasm32"))]
        {
            taken += 1;
        }
        meter.work(stored.zlib().len(), 0)?;
        walk.seen.insert(oid);
        if stored.object_type == ObjectType::Blob {
            continue;
        }
        let content = stored.content_metered(&mut |n| meter.work(n, 0))?;
        let hex = store::oid_hex(&oid);
        match stored.object_type {
            ObjectType::Commit => {
                let refs = object::commit_refs(&content).map_err(|e| format!("commit {hex}: {e}"))?;
                walk.queue.push(refs.tree);
                walk.queue.extend(refs.parents);
            }
            ObjectType::Tag => walk.queue.push(object::tag_target(&content).map_err(|e| format!("tag {hex}: {e}"))?),
            ObjectType::Tree => {
                // Every entry is queued and read by the type it is stored
                // as, whatever its mode says: a blob's mode on a stored
                // tree or commit is that object, whose own objects must be
                // here too, as a push's check and a clone follow them
                // (pack.rs `children`). A submodule's commit is not this
                // repo's.
                for entry in object::tree_entries(&content).map_err(|e| format!("tree {hex}: {e}"))? {
                    if object::is_gitlink_mode(&entry.mode) || walk.seen.contains(&entry.oid) {
                        continue;
                    }
                    walk.queue.push(entry.oid);
                }
            }
            ObjectType::Blob => {}
        }
    }
    let staged = walk.queue.is_empty() && walk.missing.is_empty();
    Ok(Done::Stage { key, walk, from, staged })
}

/// Apply what was read (`prepare`), once charged, and say what came of
/// it: a report-status of `unpack ok` and one line of this request's.
/// State another request changed meanwhile is not overwritten: the
/// request's line says so, and the client asks again.
pub fn handle(done: Done) -> Vec<u8> {
    let now = crate::clock::now_ns();
    let line = match done {
        Done::Have { asked, lacking } => format!("ic-have {asked} {}", hex::encode(lacking)),
        Done::Part { repo_key, already: true, .. } => format!("ic-part {} stored", store::oid_hex(&repo_key.1)),
        Done::Part { repo_key, object_type, size, offset, payload, generation, stored, .. } => STATE.with(|s| {
            let mut s = s.borrow_mut();
            let hex = store::oid_hex(&repo_key.1);
            let current = s.parts.get(&repo_key);
            let held_now = current.map_or(0, |h| h.bytes.len() as u64);
            let fits = match offset {
                0 => current.map_or(0, |h| h.generation) == generation,
                _ => current.is_some_and(|h| h.generation == generation && held_now == offset),
            };
            if !fits {
                return format!("ic-part {hex} moved held {held_now}");
            }
            match stored {
                Some(value) => {
                    s.parts.remove(&repo_key);
                    if !store::has_object(&repo_key.1) {
                        store::put_stored(repo_key.1, value);
                    }
                    format!("ic-part {hex} stored")
                }
                None => {
                    if let Err(e) = room(&s.parts, &repo_key.0, &repo_key.1, offset + payload.len() as u64) {
                        return format!("ic-part {hex} refused: {e}");
                    }
                    let h = s.parts.entry(repo_key).or_insert(Held { object_type, size, bytes: Vec::new(), at_ns: now, generation });
                    if offset == 0 {
                        h.bytes.clear();
                        h.object_type = object_type;
                        h.size = size;
                    }
                    h.bytes.extend_from_slice(&payload);
                    h.at_ns = now;
                    h.generation = generation + 1;
                    format!("ic-part {hex} held {}", h.bytes.len())
                }
            }
        }),
        Done::Stage { key, staged: true, from: None, .. } if staged_tips(&key.0).contains(&key.1) => format!("ic-stage {} staged", store::oid_hex(&key.1)),
        Done::Stage { key, mut walk, from, staged } => STATE.with(|s| {
            let mut s = s.borrow_mut();
            let hex = store::oid_hex(&key.1);
            if s.walks.get(&key).map(|w| w.generation) != from {
                return format!("ic-stage {hex} moved");
            }
            if staged {
                s.walks.remove(&key);
                let tips = s.staged.entry(key.0.clone()).or_default();
                if tips.len() >= STAGED_PER_REPO && !tips.contains_key(&key.1) {
                    // The oldest goes.
                    if let Some(oldest) = tips.iter().min_by_key(|(_, at)| **at).map(|(t, _)| *t) {
                        tips.remove(&oldest);
                    }
                }
                tips.insert(key.1, now);
                return format!("ic-stage {hex} staged");
            }
            walk.at_ns = now;
            walk.generation = from.map_or(1, |g| g + 1);
            let line = match walk.missing.is_empty() {
                true => format!("ic-stage {hex} walking {} {}", walk.seen.len(), walk.queue.len()),
                // A tree of many blobs can take the list past its bound
                // in one go: what is not named is found again at the next
                // step. (A pkt-line holds 65,516 bytes; 1,000 ids are 41,000.)
                false => format!("ic-stage {hex} missing {}", walk.missing.iter().take(MISSING_LIST).map(store::oid_hex).collect::<Vec<_>>().join(" ")),
            };
            s.walks.insert(key, walk);
            line
        }),
    };
    let mut report = pkt_line(b"unpack ok\n");
    report.extend_from_slice(&pkt_line(format!("{line}\n").as_bytes()));
    report.extend_from_slice(FLUSH_PKT);
    report
}

#[cfg(test)]
pub(crate) fn clear_for_tests() {
    STATE.with(|s| *s.borrow_mut() = State::default());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receive;
    use crate::smart_http::Service;
    use sha1::{Digest, Sha1};

    fn oid(t: ObjectType, content: &[u8]) -> Oid {
        store::oid_of(t, content)
    }

    /// A pack of whole objects, as a client of uploads sends one.
    fn pack_of(objects: &[(ObjectType, &[u8])]) -> Vec<u8> {
        let mut pack = b"PACK".to_vec();
        pack.extend_from_slice(&2u32.to_be_bytes());
        pack.extend_from_slice(&(objects.len() as u32).to_be_bytes());
        for (t, content) in objects {
            let mut size = content.len() as u64;
            let mut byte = ((*t as u8) << 4) | (size & 0x0F) as u8;
            size >>= 4;
            while size > 0 {
                pack.push(byte | 0x80);
                byte = (size & 0x7F) as u8;
                size >>= 7;
            }
            pack.push(byte);
            let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            std::io::Write::write_all(&mut enc, content).unwrap();
            pack.extend_from_slice(&enc.finish().unwrap());
        }
        let digest: [u8; 20] = Sha1::digest(&pack).into();
        pack.extend_from_slice(&digest);
        pack
    }

    /// A request: its line (none for a batch), the flush, its payload.
    fn request(line: Option<&str>, payload: &[u8]) -> Vec<u8> {
        let mut body = line.map(|l| pkt_line(format!("{l}\n").as_bytes())).unwrap_or_default();
        body.extend_from_slice(FLUSH_PKT);
        body.extend_from_slice(payload);
        body
    }

    /// Send a request as the push path would (charge aside): its report.
    fn send(repo: &str, body: &[u8]) -> String {
        match receive::parse_request(body) {
            Ok(r) => String::from_utf8(receive::apply(repo, r, body).report).unwrap(),
            Err(e) => format!("unparsed: {e}"),
        }
    }

    fn tree(entries: &[(&str, &str, &Oid)]) -> Vec<u8> {
        let mut t = Vec::new();
        for (mode, name, oid) in entries {
            t.extend_from_slice(format!("{mode} {name}\0").as_bytes());
            t.extend_from_slice(oid.as_slice());
        }
        t
    }

    fn commit(tree: &Oid, parent: Option<&Oid>, msg: &str) -> Vec<u8> {
        let parent = parent.map(|p| format!("parent {}\n", store::oid_hex(p))).unwrap_or_default();
        format!("tree {}\n{parent}author a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\n{msg}\n", store::oid_hex(tree)).into_bytes()
    }

    /// Bytes that do not deflate.
    fn noise(n: usize) -> Vec<u8> {
        let mut block: [u8; 20] = Sha1::digest(b"noise").into();
        let mut out = Vec::with_capacity(n + 20);
        while out.len() < n {
            out.extend_from_slice(&block);
            block = Sha1::digest(block).into();
        }
        out.truncate(n);
        out
    }

    /// Two commits: the first with a small file and a large one, the
    /// second with the small file changed. The objects in the order a
    /// client could send them, and the large blob apart.
    struct History {
        small: Vec<(ObjectType, Vec<u8>)>,
        big: Vec<u8>,
        big_oid: Oid,
        first: Oid,
        tip: Oid,
    }

    fn history() -> History {
        let a = b"hello\n".to_vec();
        let a2 = b"hello again\n".to_vec();
        let big = noise(300_000);
        let (a_oid, a2_oid, big_oid) = (oid(ObjectType::Blob, &a), oid(ObjectType::Blob, &a2), oid(ObjectType::Blob, &big));
        let sub = tree(&[("100644", "deep.txt", &a_oid)]);
        let sub_oid = oid(ObjectType::Tree, &sub);
        let t1 = tree(&[("100644", "a.txt", &a_oid), ("100644", "big.bin", &big_oid), ("40000", "sub", &sub_oid)]);
        let t1_oid = oid(ObjectType::Tree, &t1);
        let c1 = commit(&t1_oid, None, "one");
        let first = oid(ObjectType::Commit, &c1);
        let t2 = tree(&[("100644", "a.txt", &a2_oid), ("100644", "big.bin", &big_oid), ("40000", "sub", &sub_oid)]);
        let t2_oid = oid(ObjectType::Tree, &t2);
        let c2 = commit(&t2_oid, Some(&first), "two");
        let tip = oid(ObjectType::Commit, &c2);
        History {
            small: vec![(ObjectType::Blob, a), (ObjectType::Blob, a2), (ObjectType::Tree, sub), (ObjectType::Tree, t1), (ObjectType::Tree, t2), (ObjectType::Commit, c1), (ObjectType::Commit, c2)],
            big,
            big_oid,
            first,
            tip,
        }
    }

    fn batch(objects: &[(ObjectType, Vec<u8>)]) -> Vec<u8> {
        let refs: Vec<(ObjectType, &[u8])> = objects.iter().map(|(t, c)| (*t, c.as_slice())).collect();
        request(None, &pack_of(&refs))
    }

    fn line_of(report: &str) -> &str {
        // "<len>unpack ok\n<len><line>\n0000"
        assert!(report.starts_with("000eunpack ok\n"), "{report}");
        let rest = &report[14..];
        rest[4..rest.len() - 4].trim_end_matches('\n')
    }

    fn fresh(repo: &str) {
        clear_for_tests();
        set_step_objects_for_tests(usize::MAX);
        store::create_repo(repo).unwrap();
    }

    /// A batch is a push with no commands: its pack is stored, and no ref
    /// moves.
    #[test]
    fn a_batch_stores_its_objects_and_moves_nothing() {
        fresh("batch");
        let h = history();
        let report = send("batch", &batch(&h.small));
        assert_eq!(report, "000eunpack ok\n0000");
        for (t, c) in &h.small {
            assert!(store::has_object(&oid(*t, c)));
        }
        assert!(store::list_refs("batch").is_empty());
    }

    /// `ic-have` names, of the ids it is asked, the ones the store lacks.
    #[test]
    fn have_names_what_the_store_lacks() {
        fresh("have");
        let h = history();
        send("have", &batch(&h.small[..1]));
        let ids: Vec<u8> = [oid(h.small[0].0, &h.small[0].1), h.big_oid, h.tip].iter().flat_map(|o| o.as_slice().to_vec()).collect();
        let report = send("have", &request(Some("ic-have"), &ids));
        // Bits 1 and 2: the second and the third.
        assert_eq!(line_of(&report), "ic-have 3 06");
        let report = send("have", &request(Some("ic-have"), &ids[..19]));
        assert!(report.contains("unpack ic-have: the ids are 20 bytes each"), "{report}");
    }

    /// An object too large for a request comes in parts, in order; the
    /// last is hashed against the id and the object stored.
    #[test]
    fn a_large_object_comes_in_parts() {
        fresh("parts");
        let h = history();
        let hex = store::oid_hex(&h.big_oid);
        let part = |offset: usize, len: usize| request(Some(&format!("ic-part {hex} blob {} {offset}", h.big.len())), &h.big[offset..offset + len]);
        assert_eq!(line_of(&send("parts", &part(0, 100_000))), format!("ic-part {hex} held 100000"));
        // Out of order: refused, naming what is held.
        let report = send("parts", &part(150_000, 50_000));
        assert!(report.contains(&format!("unpack ic-part {hex}: held 100000 bytes, not 150000")), "{report}");
        assert_eq!(line_of(&send("parts", &part(100_000, 100_000))), format!("ic-part {hex} held 200000"));
        assert!(!store::has_object(&h.big_oid));
        assert_eq!(line_of(&send("parts", &part(200_000, 100_000))), format!("ic-part {hex} stored"));
        assert_eq!(store::get_object_parsed_metered(&h.big_oid, &mut |_| Ok(())).unwrap().unwrap(), (ObjectType::Blob, h.big.clone()));
        // Sent again: stored already, nothing held.
        assert_eq!(line_of(&send("parts", &part(0, 100_000))), format!("ic-part {hex} stored"));
        assert!(STATE.with(|s| s.borrow().parts.is_empty()));
        // Content that is not the id's is refused at the last part, and
        // nothing is stored.
        let other = noise(1_000);
        let wrong = store::oid_hex(&oid(ObjectType::Blob, b"something else"));
        let first = request(Some(&format!("ic-part {wrong} blob 1000 0")), &other[..600]);
        send("parts", &first);
        let report = send("parts", &request(Some(&format!("ic-part {wrong} blob 1000 600")), &other[600..]));
        assert!(report.contains(&format!("unpack ic-part {wrong}: the content's id is {}", store::oid_hex(&oid(ObjectType::Blob, &other)))), "{report}");
        // Past the object's size, or past the largest object: refused.
        let report = send("parts", &request(Some(&format!("ic-part {wrong} blob 10 5")), b"123456"));
        assert!(report.contains("ends past the object's 10 bytes"), "{report}");
        let report = send("parts", &request(Some(&format!("ic-part {wrong} blob {} 0", pack::MAX_OBJECT + 1)), b"1"));
        assert!(report.contains("the most is"), "{report}");
    }

    /// Parts not added to within the hour are dropped; the object starts
    /// over.
    #[test]
    fn parts_are_dropped_after_an_idle_hour() {
        fresh("idle");
        let h = history();
        let hex = store::oid_hex(&h.big_oid);
        let start = crate::clock::now_ns();
        send("idle", &request(Some(&format!("ic-part {hex} blob {} 0", h.big.len())), &h.big[..1_000]));
        crate::clock::set_test_now(start + IDLE_NS);
        let report = send("idle", &request(Some(&format!("ic-part {hex} blob {} 1000", h.big.len())), &h.big[1_000..2_000]));
        crate::clock::set_test_now(start);
        assert!(report.contains("held 0 bytes, not 1000"), "{report}");
    }

    /// A tip is shown whole in steps, naming what it lacks; once staged it
    /// is offered as a `.have`, and a push of nothing moves the ref to it.
    #[test]
    fn a_tip_is_staged_in_steps_and_pushed_with_nothing() {
        fresh("stage");
        let h = history();
        send("stage", &batch(&h.small));
        let hex = store::oid_hex(&h.tip);
        let stage = || line_of(&send("stage", &request(Some(&format!("ic-stage {hex}")), b""))).to_string();
        // A step reads two objects. What a step finds missing is named at
        // once, with the walk left where it was, so the client sends it
        // while the walk goes on.
        set_step_objects_for_tests(2);
        let mut lines = vec![stage()];
        while lines.last().unwrap().contains("walking") {
            lines.push(stage());
        }
        assert!(lines.len() >= 2 && lines[0].contains("walking"), "{lines:?}");
        assert_eq!(lines.last().unwrap(), &format!("ic-stage {hex} missing {}", store::oid_hex(&h.big_oid)));
        assert!(staged_tips("stage").is_empty());
        // Not staged, the push of nothing is refused: the walk finds the
        // large blob missing.
        let push = || {
            let mut body = pkt_line(format!("{} {hex} refs/heads/main\0 report-status\n", crate::smart_http::ZERO_OID).as_bytes());
            body.extend_from_slice(FLUSH_PKT);
            body.extend_from_slice(&pack_of(&[]));
            send("stage", &body)
        };
        assert!(push().contains("ng refs/heads/main missing objects"), "{}", push());
        // Sent, and staged in the steps after.
        send("stage", &batch(&[(ObjectType::Blob, h.big.clone())]));
        let mut last = stage();
        for _ in 0..10 {
            if !last.contains("walking") {
                break;
            }
            last = stage();
        }
        assert_eq!(last, format!("ic-stage {hex} staged"));
        assert_eq!(staged_tips("stage"), vec![h.tip]);
        assert!(STATE.with(|s| s.borrow().walks.is_empty()));
        assert_eq!(stage(), format!("ic-stage {hex} staged"));
        // Offered to the writers as a `.have`, leading with the
        // capabilities when the repo has no ref.
        let ad = String::from_utf8(crate::smart_http::advertisement("stage", Service::ReceivePack, "refs/heads/main")).unwrap();
        assert!(ad.contains(&format!("{hex} .have\0")), "{ad}");
        // The push of nothing: the check stops at the staged tip.
        set_step_objects_for_tests(usize::MAX);
        let report = push();
        assert!(report.contains("ok refs/heads/main"), "{report}");
        assert_eq!(store::get_ref("stage", "refs/heads/main"), Some(h.tip));
        // Landed: staged no more, and no longer offered.
        assert!(staged_tips("stage").is_empty());
        let ad = String::from_utf8(crate::smart_http::advertisement("stage", Service::ReceivePack, "refs/heads/main")).unwrap();
        assert!(!ad.contains(".have"), "{ad}");
    }

    /// The walk of a tip stops at the history the repo's refs reach: a
    /// commit on top of a pushed one walks what it adds.
    #[test]
    fn a_walk_stops_at_the_history_the_refs_reach() {
        fresh("onto");
        let h = history();
        send("onto", &batch(&h.small));
        send("onto", &batch(&[(ObjectType::Blob, h.big.clone())]));
        store::set_ref("onto", "refs/heads/main", h.first).unwrap();
        let hex = store::oid_hex(&h.tip);
        set_step_objects_for_tests(1);
        // A step reads one object: the tip, its tree, and each object the
        // tree names, read by its own type (the subtree and its file, the
        // large file, the changed file). The first commit is where it
        // stops: it and its parents are not read.
        let mut steps = 0;
        loop {
            steps += 1;
            if line_of(&send("onto", &request(Some(&format!("ic-stage {hex}")), b""))).ends_with("staged") {
                break;
            }
        }
        assert_eq!(steps, 6);
    }

    /// Two requests read against one state: the second to be applied finds
    /// it moved, and changes nothing.
    #[test]
    fn a_step_read_against_a_state_since_moved_changes_nothing() {
        fresh("race");
        let h = history();
        send("race", &batch(&h.small));
        set_step_objects_for_tests(1);
        let body = request(Some(&format!("ic-stage {}", store::oid_hex(&h.tip))), b"");
        let one = receive::parse_request(&body).unwrap();
        let two = receive::parse_request(&body).unwrap();
        let first = receive::prepare("race", &one, &body, &mut |_| Ok(())).ok().unwrap();
        let second = receive::prepare("race", &two, &body, &mut |_| Ok(())).ok().unwrap();
        let a = String::from_utf8(receive::handle("race", one, first).report).unwrap();
        let b = String::from_utf8(receive::handle("race", two, second).report).unwrap();
        assert!(a.contains("walking"), "{a}");
        assert!(b.contains("moved"), "{b}");
    }

    /// Two parts read against the same room, before either is applied (the
    /// charge between reading and applying is awaited): the one applied
    /// second is refused, and the parts held stay within the repo's bound.
    #[test]
    fn parts_read_against_the_same_room_hold_no_more_than_it() {
        fresh("room");
        let half = (PARTS_PER_REPO / 2 + 1) as usize;
        let payload = vec![0u8; half];
        let body = |name: &[u8]| {
            let hex = store::oid_hex(&oid(ObjectType::Blob, name));
            request(Some(&format!("ic-part {hex} blob {PARTS_PER_REPO} 0")), &payload)
        };
        let (b1, b2) = (body(b"one"), body(b"two"));
        let (r1, r2) = (receive::parse_request(&b1).unwrap(), receive::parse_request(&b2).unwrap());
        let first = receive::prepare("room", &r1, &b1, &mut |_| Ok(())).ok().unwrap();
        let second = receive::prepare("room", &r2, &b2, &mut |_| Ok(())).ok().unwrap();
        let a = String::from_utf8(receive::handle("room", r1, first).report).unwrap();
        let b = String::from_utf8(receive::handle("room", r2, second).report).unwrap();
        assert!(a.contains(&format!("held {half}")), "{a}");
        assert!(b.contains(" refused: ") && b.contains("would hold more than"), "{b}");
        let held: u64 = STATE.with(|s| s.borrow().parts.values().map(|h| h.bytes.len() as u64).sum());
        assert_eq!(held, half as u64);
    }

    /// A tree's entry is read as the object it is stored as, whatever its
    /// mode says: a stored tree under a blob's mode, whose own blob is
    /// missing, keeps the tip from being staged until that blob comes, as
    /// a push's check and a clone would follow it.
    #[test]
    fn a_tree_under_a_blobs_mode_is_walked_as_a_tree() {
        fresh("mode");
        let lost = b"never sent\n".to_vec();
        let lost_oid = oid(ObjectType::Blob, &lost);
        let inner = tree(&[("100644", "lost.txt", &lost_oid)]);
        let inner_oid = oid(ObjectType::Tree, &inner);
        let top = tree(&[("100644", "looks-like-a-file", &inner_oid)]);
        let top_oid = oid(ObjectType::Tree, &top);
        let c = commit(&top_oid, None, "mode");
        let tip = oid(ObjectType::Commit, &c);
        send("mode", &batch(&[(ObjectType::Tree, inner), (ObjectType::Tree, top), (ObjectType::Commit, c)]));
        let hex = store::oid_hex(&tip);
        let stage = || line_of(&send("mode", &request(Some(&format!("ic-stage {hex}")), b""))).to_string();
        assert_eq!(stage(), format!("ic-stage {hex} missing {}", store::oid_hex(&lost_oid)));
        send("mode", &batch(&[(ObjectType::Blob, lost)]));
        assert_eq!(stage(), format!("ic-stage {hex} staged"));
    }

    /// A staged tip is kept a day, and no repo holds more than
    /// `STAGED_PER_REPO`.
    #[test]
    fn staged_tips_are_kept_a_day() {
        fresh("day");
        let h = history();
        send("day", &batch(&h.small));
        send("day", &batch(&[(ObjectType::Blob, h.big.clone())]));
        let start = crate::clock::now_ns();
        send("day", &request(Some(&format!("ic-stage {}", store::oid_hex(&h.first))), b""));
        assert_eq!(staged_tips("day"), vec![h.first]);
        crate::clock::set_test_now(start + STAGED_NS);
        assert!(staged_tips("day").is_empty());
        let ad = String::from_utf8(crate::smart_http::advertisement("day", Service::ReceivePack, "refs/heads/main")).unwrap();
        crate::clock::set_test_now(start);
        assert!(!ad.contains(".have"), "{ad}");
    }

    /// A tree of more missing blobs than a step names: the step names
    /// `MISSING_LIST` of them, in one pkt-line, and the next the rest.
    #[test]
    fn a_step_names_at_most_its_list_of_missing_objects() {
        fresh("many");
        let blobs: Vec<Vec<u8>> = (0..MISSING_LIST + 5).map(|i| format!("blob {i}\n").into_bytes()).collect();
        let oids: Vec<Oid> = blobs.iter().map(|b| oid(ObjectType::Blob, b)).collect();
        let names: Vec<String> = (0..oids.len()).map(|i| format!("f{i:05}")).collect();
        let entries: Vec<(&str, &str, &Oid)> = names.iter().zip(&oids).map(|(n, o)| ("100644", n.as_str(), o)).collect();
        let t = tree(&entries);
        let c = commit(&oid(ObjectType::Tree, &t), None, "many");
        let tip = oid(ObjectType::Commit, &c);
        send("many", &batch(&[(ObjectType::Tree, t), (ObjectType::Commit, c)]));
        let hex = store::oid_hex(&tip);
        let stage = || line_of(&send("many", &request(Some(&format!("ic-stage {hex}")), b""))).to_string();
        let first = stage();
        assert_eq!(first.split(' ').count() - 3, MISSING_LIST, "{}", &first[..80]);
        let named: Vec<Oid> = first.split(' ').skip(3).map(|h| store::parse_oid(h).unwrap()).collect();
        let sent: Vec<(ObjectType, Vec<u8>)> = blobs.iter().zip(&oids).filter(|(_, o)| named.contains(o)).map(|(b, _)| (ObjectType::Blob, b.clone())).collect();
        send("many", &batch(&sent));
        let second = stage();
        assert_eq!(second.split(' ').count() - 3, 5, "{second}");
        let rest: Vec<(ObjectType, Vec<u8>)> = blobs.iter().zip(&oids).filter(|(_, o)| !named.contains(o)).map(|(b, _)| (ObjectType::Blob, b.clone())).collect();
        send("many", &batch(&rest));
        assert_eq!(stage(), format!("ic-stage {hex} staged"));
    }

    /// What is read off a request's first line.
    #[test]
    fn a_request_of_uploads_is_one_line() {
        let tip = "cef80612845a57d04f793619713e8b62234a8381";
        assert_eq!(parse_op(format!("ic-stage {tip}\n").as_bytes()), Some(Ok(Op::Stage { tip: store::parse_oid(tip).unwrap() })));
        assert!(parse_op(format!("ic-stage {tip} more\n").as_bytes()).unwrap().is_err());
        assert!(parse_op(format!("ic-part {tip} blob 10\n").as_bytes()).unwrap().is_err());
        assert!(parse_op(format!("ic-part {tip} bob 10 0\n").as_bytes()).unwrap().is_err());
        assert_eq!(parse_op(format!("{} {tip} refs/heads/main\0 report-status\n", crate::smart_http::ZERO_OID).as_bytes()), None);
        // A second line, or a payload on a stage: refused.
        let mut body = pkt_line(format!("ic-stage {tip}\n").as_bytes());
        body.extend_from_slice(&pkt_line(b"ic-have\n"));
        body.extend_from_slice(FLUSH_PKT);
        assert!(receive::parse_request(&body).is_err());
        store::create_repo("one-line").unwrap();
        let report = send("one-line", &request(Some(&format!("ic-stage {tip}")), b"x"));
        assert!(report.contains("unpack ic-stage carries nothing after its line"), "{report}");
    }
}
