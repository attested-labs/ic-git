//! Stable-memory object store, refs, repos and push tokens: the git side.
//! The authority's maps are in records.rs, the layout in memory.rs.
//!
//! Objects are global (content-addressed, shared across repos); refs and repo
//! metadata are namespaced by repo name. Object values are stored as a 1-byte
//! packfile type code, the content's length, and zlib(content) - the same
//! zlib stream a pack entry carries, so the pack writer can serve objects
//! without recompressing. Every stream is one this store deflated: a stream
//! is served to git as it is stored, and one a client sent may inflate here
//! and not in git (`sound_zlib`).

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use ic_stable_structures::StableBTreeMap;
use sha1::Digest;
use sha2::Sha256;
use std::cell::RefCell;
use std::io::{Read, Write};
use std::ops::Bound;

use crate::kv::page;
use crate::memory::Memory;

pub use ic_git_types::oid::{oid_hex, parse_oid, Oid};

/// Git object type; discriminants are the packfile type codes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ObjectType {
    Commit = 1,
    Tree = 2,
    Blob = 3,
    Tag = 4,
}

impl ObjectType {
    pub fn as_str(self) -> &'static str {
        match self {
            ObjectType::Commit => "commit",
            ObjectType::Tree => "tree",
            ObjectType::Blob => "blob",
            ObjectType::Tag => "tag",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "commit" => Ok(ObjectType::Commit),
            "tree" => Ok(ObjectType::Tree),
            "blob" => Ok(ObjectType::Blob),
            "tag" => Ok(ObjectType::Tag),
            _ => Err(format!("invalid object type: {s}")),
        }
    }

    pub fn from_pack_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(ObjectType::Commit),
            2 => Some(ObjectType::Tree),
            3 => Some(ObjectType::Blob),
            4 => Some(ObjectType::Tag),
            _ => None,
        }
    }
}

thread_local! {
    /// oid -> [pack type code][content len u32 LE][zlib(content)]
    /// The length prefix lets the pack writer emit the entry size header
    /// without inflating the object.
    static OBJECTS: RefCell<StableBTreeMap<Oid, Vec<u8>, Memory>> = RefCell::new(
        StableBTreeMap::init(crate::memory::get(crate::memory::MEM_OBJECTS)),
    );

    /// "<repo>\0<refname>" -> oid
    static REFS: RefCell<StableBTreeMap<String, Oid, Memory>> = RefCell::new(
        StableBTreeMap::init(crate::memory::get(crate::memory::MEM_REFS)),
    );

    /// repo name -> HEAD symref target (e.g. "refs/heads/main")
    static REPOS: RefCell<StableBTreeMap<String, String, Memory>> = RefCell::new(
        StableBTreeMap::init(crate::memory::get(crate::memory::MEM_REPOS)),
    );

    /// hex(sha256(push token)) -> the token's record (tokens.rs owns the
    /// value format; a bare repo name before expiry existed).
    static TOKENS: RefCell<StableBTreeMap<String, String, Memory>> = RefCell::new(
        StableBTreeMap::init(crate::memory::get(crate::memory::MEM_TOKENS)),
    );

    /// Secondary keys over TOKENS, so a repo's tokens and the expired ones
    /// are range reads rather than scans of every token (tokens.rs owns the
    /// key format).
    static TOKEN_INDEX: RefCell<StableBTreeMap<String, (), Memory>> = RefCell::new(
        StableBTreeMap::init(crate::memory::get(crate::memory::MEM_TOKEN_INDEX)),
    );

}

// --- objects ----------------------------------------------------------------

/// Canonical object header: "<type> <len>\0". The oid is the SHA-1 of this
/// header followed by the content.
fn canonical_header(object_type: ObjectType, len: usize) -> String {
    format!("{} {len}\0", object_type.as_str())
}

/// The oid of an object: SHA-1 of its canonical form, computed with
/// collision detection (the SHAttered attack and its kin). A pushed object
/// is hashed by `oid_of_metered`, which refuses one; an object this side
/// builds itself is never one, and a detected collision there traps, so
/// the message's writes are undone rather than an object kept under an id
/// another can share.
fn compute_oid(object_type: ObjectType, content: &[u8]) -> Oid {
    let mut hasher = sha1_checked::Sha1::new();
    sha1_checked::Digest::update(&mut hasher, canonical_header(object_type, content.len()).as_bytes());
    sha1_checked::Digest::update(&mut hasher, content);
    match checked_oid(hasher) {
        Ok(oid) => oid,
        Err(e) => panic!("{e}"),
    }
}

/// The hasher's oid, or why there is none: a detected collision attack.
fn checked_oid(hasher: sha1_checked::Sha1) -> Result<Oid, String> {
    let r = hasher.try_finalize();
    if r.has_collision() {
        return Err("SHA-1 collision attack detected in an object: refused".into());
    }
    Ok(Oid::try_from(r.hash().as_slice()).unwrap())
}

/// Store a git object. Returns the oid (SHA-1 of the canonical form).
pub fn put_object(object_type: ObjectType, content: &[u8]) -> Oid {
    let oid = compute_oid(object_type, content);
    // contains_key is a keys-only probe; on a duplicate it skips the deflate,
    // which dominates the cost of the extra traversal on the miss path.
    if !has_object(&oid) {
        put_stored(oid, stored_value(object_type, content));
    }
    oid
}

// An object in two steps, for a caller that has to know what it will store
// before it stores it (pack::prepare): the oid, the value the store keeps
// under it, and the write.
//
// The metered forms do the same work a chunk at a time, and call `work`
// with each chunk's bytes, stopping at its first `Err`: a pack's read
// stops wherever its payer's cover, or the message, runs out
// (pack::prepare_metered), and never traps for want of instructions.

/// The most bytes of work between two calls of a metered form's `work`:
/// a read may go past its payer's cover by the work since its last check
/// (mirror::Hold::check), so a step is small.
pub const WORK_CHUNK: usize = 64 << 10;

/// The most input one step of an inflate reads. A zlib stream can make
/// work of its input with no output to show for it (deflate blocks that
/// hold nothing cost thousands of instructions a byte), so a step is
/// bounded by what it reads as well as by what it makes.
const INFLATE_STEP_IN: usize = 4 << 10;

/// What a metered form reports its work to.
pub type Work<'a> = dyn FnMut(usize) -> Result<(), String> + 'a;

/// `oid_of`, metered.
pub fn oid_of_metered(object_type: ObjectType, content: &[u8], work: &mut Work) -> Result<Oid, String> {
    let mut hasher = sha1_checked::Sha1::new();
    sha1_checked::Digest::update(&mut hasher, canonical_header(object_type, content.len()).as_bytes());
    for chunk in content.chunks(WORK_CHUNK) {
        work(chunk.len())?;
        sha1_checked::Digest::update(&mut hasher, chunk);
    }
    checked_oid(hasher)
}

/// `stored_value`, metered, with what it has deflated so far in `storing`
/// at each chunk: what the value will be is checked as it grows, not
/// guessed before (a delta's object of a megabyte may deflate to a few
/// kilobytes, or not at all).
pub fn stored_value_metered(object_type: ObjectType, content: &[u8], work: &mut Work, storing: &std::cell::Cell<u64>) -> Result<Vec<u8>, String> {
    stored_value_metered_at(object_type, content, Compression::default(), work, storing)
}

/// `stored_value_metered` at the fastest level: for an object too large
/// for one request (upload.rs), whose deflate at the default level could
/// take more of its message than its size allows (up to about 2,200
/// instructions a byte, against at most about 250 here; measured
/// 2026-11-30 with canbench).
pub fn stored_value_fast_metered(object_type: ObjectType, content: &[u8], work: &mut Work) -> Result<Vec<u8>, String> {
    stored_value_metered_at(object_type, content, Compression::fast(), work, &std::cell::Cell::new(0))
}

fn stored_value_metered_at(object_type: ObjectType, content: &[u8], level: Compression, work: &mut Work, storing: &std::cell::Cell<u64>) -> Result<Vec<u8>, String> {
    let mut value = Vec::with_capacity(5 + content.len() / 2);
    value.push(object_type as u8);
    value.extend_from_slice(&(content.len() as u32).to_le_bytes());
    let mut enc = ZlibEncoder::new(value, level);
    for chunk in content.chunks(WORK_CHUNK) {
        storing.set(enc.get_ref().len() as u64);
        work(chunk.len())?;
        enc.write_all(chunk).expect("in-memory write");
    }
    storing.set(0);
    Ok(enc.finish().expect("in-memory finish"))
}

thread_local! {
    /// One inflater, reset for each stream (which zeroes its window, so no
    /// stream reads what another left there): every entry of a pack is a
    /// stream, and making an inflater was most of what an empty one cost.
    static INFLATER: RefCell<flate2::Decompress> = RefCell::new(flate2::Decompress::new(true));
}

/// The content of a zlib stream at the start of `zlib`, of no more than
/// `most` bytes inflated, and how many bytes of `zlib` it took; metered by
/// what it reads and what it makes, `work` called after each step (at
/// most `INFLATE_STEP_IN` read, `WORK_CHUNK` made), an empty stream's
/// included. `Err` past `most`; a zlib error starts "zlib:", and any
/// other is `work`'s own.
pub fn inflate_metered(zlib: &[u8], most: u64, work: &mut Work) -> Result<(Vec<u8>, usize), String> {
    INFLATER.with(|cell| match cell.try_borrow_mut() {
        Ok(mut d) => {
            d.reset(true);
            inflate_with(&mut d, zlib, most, work)
        }
        Err(_) => inflate_with(&mut flate2::Decompress::new(true), zlib, most, work),
    })
}

fn inflate_with(d: &mut flate2::Decompress, zlib: &[u8], most: u64, work: &mut Work) -> Result<(Vec<u8>, usize), String> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; WORK_CHUNK.min(most.saturating_add(1).min(usize::MAX as u64) as usize)];
    loop {
        let (taken, made) = (d.total_in(), d.total_out());
        let rest = zlib.get(taken as usize..).unwrap_or_default();
        let input = &rest[..rest.len().min(INFLATE_STEP_IN)];
        let status = d
            .decompress(input, &mut buf, flate2::FlushDecompress::None)
            .map_err(|e| format!("zlib: {e}"))?;
        let (n, read) = ((d.total_out() - made) as usize, (d.total_in() - taken) as usize);
        if out.len() as u64 + n as u64 > most {
            return Err(format!("more than {most} bytes inflated"));
        }
        work(n.max(read))?;
        out.extend_from_slice(&buf[..n]);
        match status {
            flate2::Status::StreamEnd => break,
            _ if n == 0 && read == 0 => return Err("zlib: the stream ends early".to_string()),
            _ => {}
        }
    }
    Ok((out, d.total_in() as usize))
}

/// `parse_stored`, metered.
pub fn parse_stored_metered(value: &[u8], work: &mut Work) -> Result<(ObjectType, Vec<u8>), String> {
    let stored = stored_object(value.to_vec());
    let (content, _) = inflate_metered(stored.zlib(), stored.size as u64, work)?;
    Ok((stored.object_type, content))
}

/// `get_object_parsed`, metered: `None` for an object the store has not.
pub fn get_object_parsed_metered(oid: &Oid, work: &mut Work) -> Option<Result<(ObjectType, Vec<u8>), String>> {
    let stored = get_object_stored(oid)?;
    Some(inflate_metered(stored.zlib(), stored.size as u64, work).map(|(content, _)| (stored.object_type, content)))
}

/// The oid of an object: SHA-1 of its canonical form.
pub fn oid_of(object_type: ObjectType, content: &[u8]) -> Oid {
    compute_oid(object_type, content)
}

/// The value the store keeps for an object: type, inflated size, and
/// zlib(content), deflated here.
pub fn stored_value(object_type: ObjectType, content: &[u8]) -> Vec<u8> {
    stored_value_at(object_type, content, Compression::default())
}

/// `stored_value`, deflated at `level`.
fn stored_value_at(object_type: ObjectType, content: &[u8], level: Compression) -> Vec<u8> {
    let mut value = Vec::with_capacity(5 + content.len() / 2);
    value.push(object_type as u8);
    value.extend_from_slice(&(content.len() as u32).to_le_bytes());
    let mut enc = ZlibEncoder::new(value, level);
    enc.write_all(content).expect("in-memory write");
    enc.finish().expect("in-memory finish")
}

/// Write a value made by `stored_value` under the oid `oid_of` gave.
pub fn put_stored(oid: Oid, value: Vec<u8>) {
    OBJECTS.with(|o| o.borrow_mut().insert(oid, value));
}

/// Does `zlib` inflate in zlib, and so in git, to `len` bytes? The
/// streaming inflate here (flate2's, `inflate_metered`) reads a match
/// that reaches back past the start of the output as zeros, where zlib
/// refuses the stream ("invalid distance too far back"); miniz's inflate
/// into one buffer of the whole content refuses it as zlib does, and
/// agrees with zlib on the other ways a stream is malformed. A stream is
/// served as it is stored, so one zlib refuses fails every fetch of its
/// object.
pub fn sound_zlib(zlib: &[u8], len: usize) -> bool {
    // A byte past the length, so a stream of more is refused, not cut.
    let mut out = vec![0u8; len + 1];
    miniz_oxide::inflate::decompress_slice_iter_to_slice(&mut out, std::iter::once(zlib), true, false) == Ok(len)
}

/// (type, content) of a value made by `stored_value`.
pub fn parse_stored(value: &[u8]) -> (ObjectType, Vec<u8>) {
    let stored = stored_object(value.to_vec());
    (stored.object_type, stored.content())
}

fn stored_object(value: Vec<u8>) -> StoredObject {
    StoredObject {
        object_type: ObjectType::from_pack_code(value[0]).expect("stored object has valid type code"),
        size: u32::from_le_bytes(value[1..5].try_into().unwrap()),
        value,
    }
}

/// A stored object as read from stable memory - type and inflated size are
/// parsed; the zlib(content) stream is borrowed from the value, so serving it
/// (e.g. as a pack entry) copies once and never recompresses.
pub struct StoredObject {
    pub object_type: ObjectType,
    pub size: u32,
    value: Vec<u8>,
}

impl StoredObject {
    /// A value made by `stored_value`, not yet stored: a pack's object as
    /// a push's checks read it.
    pub fn of(value: Vec<u8>) -> StoredObject {
        stored_object(value)
    }

    /// `content`, metered (`inflate_metered`).
    pub fn content_metered(&self, work: &mut Work) -> Result<Vec<u8>, String> {
        inflate_metered(self.zlib(), self.size as u64, work).map(|(content, _)| content)
    }

    /// The parents a commit names, read off the start of its content and
    /// no further: git writes the tree line first and the parent lines
    /// after it, so a walk of a commit's history inflates some fifty bytes
    /// a parent, not the commit's message, which may be megabytes (a
    /// letter repeated deflates to a few kilobytes of store). `None` for
    /// one whose first line names no tree, or with a malformed parent.
    /// The lines are read as `ic_git_types::commit` reads them, and the
    /// parents are the ones it finds: no push brings a commit with a
    /// `tree` or `parent` line further on (`pack::read`), which is what
    /// this read does not look at.
    pub fn parents(&self) -> Option<Vec<Oid>> {
        use ic_git_types::commit::{parent_line, tree_line, PARENT};
        let mut content = ZlibDecoder::new(self.zlib());
        let mut tree = [0u8; 46];
        content.read_exact(&mut tree).ok()?;
        if tree[45] != b'\n' || tree_line(&tree[..45]).is_none() {
            return None;
        }
        let mut parents = Vec::new();
        let mut line = [0u8; 48];
        while content.read_exact(&mut line).is_ok() && line.starts_with(PARENT) {
            if line[47] != b'\n' {
                return None;
            }
            parents.push(Oid::try_from(parent_line(&line[..47])?.as_slice()).ok()?);
        }
        Some(parents)
    }

    /// An annotated tag's target, read off its first line
    /// (`object <hex>`, which git requires first) without inflating the
    /// rest: a tag's message is the pusher's to make as long as a push
    /// carries, and a walk that follows tags (graph.rs) is not charged for
    /// it. `None` for a tag whose first line names no object.
    pub fn tag_target(&self) -> Option<Oid> {
        let mut line = [0u8; 48];
        ZlibDecoder::new(self.zlib()).read_exact(&mut line).ok()?;
        if !line.starts_with(b"object ") || line[47] != b'\n' {
            return None;
        }
        parse_oid(std::str::from_utf8(&line[7..47]).ok()?).ok()
    }

    /// The raw zlib(content) stream, pack-entry compatible.
    pub fn zlib(&self) -> &[u8] {
        &self.value[5..]
    }

    /// Inflate the content.
    pub fn content(&self) -> Vec<u8> {
        let mut content = Vec::with_capacity(self.size as usize);
        ZlibDecoder::new(self.zlib())
            .read_to_end(&mut content)
            .expect("stored object is valid zlib");
        content
    }
}

/// The stored value of `oid`, read whole: ic-stable-structures (0.7) has
/// no read of part of a value, so learning an object's type this way
/// costs its whole stream, up to pack::MAX_OBJECT of it. A caller that
/// reads in a loop asks its meter between reads, and one that wants only
/// the type keeps it from a read it has made (pack::history_in).
pub fn get_object_stored(oid: &Oid) -> Option<StoredObject> {
    let value = OBJECTS.with(|o| o.borrow().get(oid))?;
    #[cfg(not(target_arch = "wasm32"))]
    LOADED.with(|l| l.set(l.get() + value.len() as u64));
    Some(stored_object(value))
}

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    /// Natively (tests): the bytes of stored values read so far.
    static LOADED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Natively (tests): the bytes of stored values `get_object_stored` has
/// read on this thread, so a test can say what a request did not read.
#[cfg(not(target_arch = "wasm32"))]
pub fn loaded_for_tests() -> u64 {
    LOADED.with(|l| l.get())
}

/// Fetch an object as (type, content).
pub fn get_object_parsed(oid: &Oid) -> Option<(ObjectType, Vec<u8>)> {
    let stored = get_object_stored(oid)?;
    Some((stored.object_type, stored.content()))
}

/// Fetch an object in canonical form: "<type> <len>\0" + content.
pub fn get_object(oid: &Oid) -> Option<Vec<u8>> {
    let (object_type, content) = get_object_parsed(oid)?;
    let header = canonical_header(object_type, content.len());
    let mut canonical = Vec::with_capacity(header.len() + content.len());
    canonical.extend_from_slice(header.as_bytes());
    canonical.extend_from_slice(&content);
    Some(canonical)
}

pub fn has_object(oid: &Oid) -> bool {
    OBJECTS.with(|o| o.borrow().contains_key(oid))
}

// --- repos & refs -----------------------------------------------------------

use ic_git_types::labels::repo_label;

fn label_key(label: &str) -> String {
    format!("label:{label}")
}

/// The repo holding a label, if any. Every repo holds its own, unless an
/// older repo holds it.
pub fn label_holder(label: &str) -> Option<String> {
    crate::kv::get_json(&label_key(label))
}

/// Longest repo name, in bytes. Generous for a git repo name, and well
/// under the 512 bytes ic-name-service accepts for the `repo` text an
/// announce carries, so every repo that can be created can be announced.
pub const MAX_REPO_NAME: usize = 100;

/// Check that `name` could be created now, returning its label: a valid
/// name, not taken, whose label is not held either. `tenancy::create_repo`
/// runs this before charging the creation fee, so a refused name costs
/// nothing.
pub fn check_new_repo(name: &str) -> Result<String, String> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || name.starts_with('.')
    {
        return Err("repo names: [A-Za-z0-9._-]+, not starting with '.'".into());
    }
    // ASCII only by now, so bytes are characters.
    if name.len() > MAX_REPO_NAME {
        return Err(format!("repo names are at most {MAX_REPO_NAME} characters"));
    }
    if repo_exists(name) {
        return Err(format!("repo '{name}' already exists"));
    }
    let label = repo_label(name)?;
    if let Some(holder) = label_holder(&label) {
        return Err(format!(
            "repo name '{name}' maps to the label '{label}', which repo '{holder}' already holds"
        ));
    }
    Ok(label)
}

/// Create a repo. Its name must be new, and so must its label: once
/// "my-app" exists, "My_App" and "my.app" are refused, so every repo maps
/// to a label no other repo can take.
pub fn create_repo(name: &str) -> Result<(), String> {
    crate::transfer::check_unfrozen()?;
    let label = check_new_repo(name)?;
    REPOS.with(|r| r.borrow_mut().insert(name.to_string(), "refs/heads/main".to_string()));
    crate::kv::set_json(&label_key(&label), &name);
    Ok(())
}

pub fn repo_exists(name: &str) -> bool {
    REPOS.with(|r| r.borrow().contains_key(&name.to_string()))
}

pub fn head_target(repo: &str) -> Option<String> {
    REPOS.with(|r| r.borrow().get(&repo.to_string()))
}

pub fn list_repos() -> Vec<String> {
    REPOS.with(|r| r.borrow().iter().map(|e| e.key().clone()).collect())
}

/// The longest ref name the store keeps, in bytes.
pub const MAX_REF_NAME: usize = 1024;

/// A ref name the store keeps: under refs/, and one git itself would
/// take (`git check-ref-format`): no component empty, starting with a
/// dot or ending in `.lock`; no `..`, no `@{`, not `@`; no control
/// characters, space, `~ ^ : ? * [ \`; no trailing `/` or `.`. A name
/// git refuses would be kept and listed here, and every clone would fail
/// on it.
pub fn check_ref_name(refname: &str) -> Result<(), String> {
    let refuse = |why: &str| Err(format!("{refname:?} is not a ref name git takes: {why}"));
    if !refname.starts_with("refs/") {
        return refuse("a ref is kept under refs/ (refs/heads/..., refs/tags/...)");
    }
    if refname.len() > MAX_REF_NAME {
        return refuse(&format!("it is over {MAX_REF_NAME} bytes"));
    }
    if refname.ends_with('/') || refname.ends_with('.') {
        return refuse("it ends in / or .");
    }
    if refname.contains("..") || refname.contains("@{") || refname == "@" {
        return refuse("it holds .. or @{");
    }
    if let Some(c) = refname.chars().find(|&c| c.is_ascii_control() || " ~^:?*[\\".contains(c)) {
        return refuse(&format!("it holds {c:?}"));
    }
    for part in refname.split('/') {
        if part.is_empty() || part.starts_with('.') || part.ends_with(".lock") {
            return refuse("a component is empty, starts with a dot or ends in .lock");
        }
    }
    Ok(())
}

fn ref_key(repo: &str, refname: &str) -> String {
    format!("{repo}\0{refname}")
}

/// Refused while the git side is frozen for its move (transfer.rs), as
/// `create_repo` and `tokens::mint` are: the backstop behind the
/// endpoints' own refusals, so a write path they do not gate cannot move
/// a store being exported.
pub fn set_ref(repo: &str, refname: &str, oid: Oid) -> Result<(), String> {
    crate::transfer::check_unfrozen()?;
    if !repo_exists(repo) {
        return Err(format!("no such repo: {repo}"));
    }
    check_ref_name(refname)?;
    if !has_object(&oid) {
        return Err("target object not in store".into());
    }
    REFS.with(|r| r.borrow_mut().insert(ref_key(repo, refname), oid));
    Ok(())
}

pub fn get_ref(repo: &str, refname: &str) -> Option<Oid> {
    REFS.with(|r| r.borrow().get(&ref_key(repo, refname)))
}

pub fn delete_ref(repo: &str, refname: &str) {
    REFS.with(|r| r.borrow_mut().remove(&ref_key(repo, refname)));
}

// --- push tokens -------------------------------------------------------------

/// TOKENS key for a plaintext token; tokens are never stored in the clear.
/// Push-token policy (lifetimes, listing, the value format) lives in
/// `tokens.rs`; these are the raw map operations under it.
pub fn token_key(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

// A token record that changes changes the export: the digest of it
// (transfer.rs) starts again.
pub fn token_put(key: &str, value: String) {
    TOKENS.with(|t| t.borrow_mut().insert(key.to_string(), value));
    crate::transfer::forget_digest();
}

pub fn token_get(key: &str) -> Option<String> {
    TOKENS.with(|t| t.borrow().get(&key.to_string()))
}

pub fn token_remove(key: &str) -> bool {
    let removed = TOKENS.with(|t| t.borrow_mut().remove(&key.to_string()).is_some());
    if removed {
        crate::transfer::forget_digest();
    }
    removed
}

pub fn token_index_put(key: String) {
    TOKEN_INDEX.with(|t| t.borrow_mut().insert(key, ()));
}

pub fn token_index_remove(key: &str) {
    TOKEN_INDEX.with(|t| t.borrow_mut().remove(&key.to_string()));
}

/// At most `limit` index keys in `start..end`, in order.
pub fn token_index_range(start: &str, end: &str, limit: usize) -> Vec<String> {
    TOKEN_INDEX.with(|t| {
        t.borrow()
            .range(start.to_string()..end.to_string())
            .take(limit)
            .map(|e| e.key().clone())
            .collect()
    })
}

/// Every (key, value) whose key starts with `prefix`; "" for all of them.
pub fn token_entries(prefix: &str) -> Vec<(String, String)> {
    TOKENS.with(|t| {
        t.borrow()
            .range(prefix.to_string()..)
            .take_while(|e| e.key().starts_with(prefix))
            .map(|e| (e.key().clone(), e.value()))
            .collect()
    })
}

/// All refs of a repo, sorted by refname (git requires sorted advertisement).
pub fn list_refs(repo: &str) -> Vec<(String, Oid)> {
    let prefix = format!("{repo}\0");
    REFS.with(|r| {
        r.borrow()
            .range(prefix.clone()..)
            .take_while(|e| e.key().starts_with(&prefix))
            .map(|e| (e.key()[prefix.len()..].to_string(), e.value()))
            .collect()
    })
}

// --- the move to the git canister (transfer.rs) -----------------------------
//
// Pages of each map in key order, and the writes that take a page in on
// the other canister. An export carries values as they are stored (an
// object's type code, length and zlib stream), so the copy is byte for
// byte the original and the two digests can agree.

/// After `after`, or from the start.
fn from<K: Clone>(after: Option<&K>) -> Bound<K> {
    after.map_or(Bound::Unbounded, |k| Bound::Excluded(k.clone()))
}

pub fn export_repos(after: Option<&String>, budget: usize) -> Vec<(String, String)> {
    REPOS.with(|r| page(&r.borrow(), from(after), budget, |_| true, |k, v| k.len() + v.len()))
}

pub fn export_refs(after: Option<&String>, budget: usize) -> Vec<(String, Oid)> {
    REFS.with(|r| page(&r.borrow(), from(after), budget, |_| true, |k, _| k.len() + 20))
}

pub fn export_objects(after: Option<&Oid>, budget: usize) -> Vec<(Oid, Vec<u8>)> {
    OBJECTS.with(|o| page(&o.borrow(), from(after), budget, |_| true, |_, v| 20 + v.len()))
}

/// One object's stored value as the export carries it: for the slices of
/// one too large for a page (transfer.rs).
pub fn export_object(oid: &Oid) -> Option<Vec<u8>> {
    OBJECTS.with(|o| o.borrow().get(oid))
}

pub fn export_tokens(after: Option<&String>, budget: usize) -> Vec<(String, String)> {
    TOKENS.with(|t| page(&t.borrow(), from(after), budget, |_| true, |k, v| k.len() + v.len()))
}

/// A repo as another canister held it: its name and HEAD target. Its
/// label comes as its own record.
pub fn import_repo(name: String, head: String) {
    REPOS.with(|r| r.borrow_mut().insert(name, head));
}

/// A ref as another canister held it, by its full key ("<repo>\0<refname>").
pub fn import_ref(key: String, oid: Oid) -> Result<(), String> {
    if !key.contains('\0') {
        return Err(format!("a ref key names a repo and a ref: {key:?}"));
    }
    REFS.with(|r| r.borrow_mut().insert(key, oid));
    Ok(())
}

/// An object as another canister stored it. One already here is the same
/// object (content-addressed); a new one is taken only if its bytes are
/// what they claim: a known type code, a length that matches, and content
/// that hashes to `oid`.
pub fn import_object(oid: Oid, value: Vec<u8>) -> Result<(), String> {
    if has_object(&oid) {
        return Ok(());
    }
    let hex = oid_hex(&oid);
    if oid.as_slice().len() != 20 {
        return Err(format!("object {hex}: an oid is 20 bytes"));
    }
    if value.len() < 5 {
        return Err(format!("object {hex}: too short to be a stored object"));
    }
    let object_type = ObjectType::from_pack_code(value[0]).ok_or_else(|| format!("object {hex}: unknown type code {}", value[0]))?;
    let len = u32::from_le_bytes(value[1..5].try_into().unwrap()) as usize;
    let mut content = Vec::with_capacity(len);
    // One byte past the stated length is enough to know the stream lies;
    // a stream of zeros would otherwise inflate without bound.
    ZlibDecoder::new(&value[5..])
        .take(len as u64 + 1)
        .read_to_end(&mut content)
        .map_err(|e| format!("object {hex}: the stream does not inflate: {e}"))?;
    if content.len() != len {
        return Err(format!("object {hex}: inflates to {} bytes, {len} stated", content.len()));
    }
    if compute_oid(object_type, &content) != oid {
        return Err(format!("object {hex}: the content hashes to something else"));
    }
    OBJECTS.with(|o| o.borrow_mut().insert(oid, value));
    Ok(())
}

/// Every token record and index entry, gone: for an import that starts
/// over, since tokens are the one kind a frozen exporter can still lose
/// (a revoke, or a membership change through the mirrors).
pub fn clear_tokens() {
    TOKENS.with(|t| t.borrow_mut().clear_new());
    TOKEN_INDEX.with(|t| t.borrow_mut().clear_new());
    crate::transfer::forget_digest();
}

// --- streams git refuses ------------------------------------------------------
//
// Until 2026-11 a pack's whole entries were stored with the stream the
// client sent, so a stream that inflates here and not in zlib
// (`sound_zlib`) was taken in: its oid computed over what it inflates to
// here, and every fetch of it refused by git, for good, since the first
// value stored for an oid is the one kept and the oid of a file that is
// built (an app's wasm) is known before it is pushed. A walk of the store
// finds each such stream and stores its object with one deflated here,
// of the same content. A fetch being streamed is rebuilt from the stored
// streams a chunk at a time, so an object's stream must not change under
// it: only a stream git refuses is replaced, and a fetch that carries one
// fails already.
//
// What a page costs, measured (canbench, 2026-11, in instructions):
// checking a sound stream is its inflate, 15 to 80 a byte (an object of
// 64 MiB, under 2 billion); restreaming one is an inflate, a SHA-1 (40 a
// byte) and a deflate. At zlib's default level the deflate alone took up
// to 2,200 a byte, 20 billion for the 12.9 MB of two letters a push of
// 2 MiB brings, so a stream is deflated here at the fastest level, at
// most 250 a byte: of the contents measured, at most 7 billion for an
// object of 64 MiB, and each step's worst a byte together come to 24
// billion. A page stops between objects once it has taken 10 billion,
// so with the object it is on it stays under a message's 40 billion. An
// object of more than 64 MiB (pack::MAX_OBJECT), which only a push
// before 2026-11 stored, is named and not read.

/// The most content a page of `restream_page` checks, inflated: a few
/// billion instructions. A page is one object at least.
pub const RESTREAM_PAGE: usize = 128 << 20;

/// The instructions a page may have taken when it stops between two
/// objects, leaving the rest of a message's 40 billion to the object it
/// is on (above). A page that went past them would trap, undo its
/// repairs and say nothing of where to go on, and the next call would
/// trap the same.
pub const RESTREAM_INSTRUCTIONS: u64 = 10_000_000_000;

/// A page of the walk (`restream_page`), oids in hex.
#[derive(candid::CandidType, serde::Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Restreamed {
    /// How many objects the page went through.
    pub checked: u64,
    /// Those whose stream git refuses, now stored with one deflated here.
    pub restreamed: Vec<String>,
    /// Those whose stream does not inflate here either, to content of
    /// their oid: left as they are.
    pub unreadable: Vec<String>,
    /// Those of more content than an object may have (pack::MAX_OBJECT),
    /// stored before there was a most: not read, since one may take more
    /// than a message holds; left as they are.
    pub too_large: Vec<String>,
    /// The oid the next page starts after; none once the walk is done.
    pub next: Option<String>,
}

/// One page of the walk, the objects after `after` (or from the first)
/// whose content comes to `budget` bytes, asking `more` before each
/// object after the first whether to go on (in the canister, whether the
/// page's instructions are still under RESTREAM_INSTRUCTIONS); where it
/// stops, the next page starts.
pub fn restream_page(after: Option<&Oid>, budget: usize, more: &mut dyn FnMut() -> bool) -> Restreamed {
    let stated = |v: &Vec<u8>| v.get(1..5).map_or(0, |n| u32::from_le_bytes(n.try_into().unwrap()) as usize);
    let values = OBJECTS.with(|o| page(&o.borrow(), from(after), budget, |_| true, |_, v| stated(v).max(1)));
    let mut out = Restreamed::default();
    let mut last: Option<Oid> = None;
    let mut stopped = false;
    for (oid, value) in &values {
        if last.is_some() && !more() {
            stopped = true;
            break;
        }
        last = Some(*oid);
        out.checked += 1;
        let len = stated(value);
        if len as u64 > crate::pack::MAX_OBJECT {
            out.too_large.push(oid_hex(oid));
            continue;
        }
        if value.len() >= 5 && sound_zlib(&value[5..], len) {
            continue;
        }
        match restreamed(oid, value, len) {
            Some(fresh) => {
                put_stored(*oid, fresh);
                out.restreamed.push(oid_hex(oid));
            }
            None => out.unreadable.push(oid_hex(oid)),
        }
    }
    out.next = last
        .filter(|l| stopped || OBJECTS.with(|o| o.borrow().range((Bound::Excluded(*l), Bound::Unbounded)).next().is_some()))
        .map(|l| oid_hex(&l));
    out
}

/// `value` with a stream deflated here at the fastest level, of the
/// content the store reads in it: when that is `len` bytes and hashes to
/// `oid`.
fn restreamed(oid: &Oid, value: &[u8], len: usize) -> Option<Vec<u8>> {
    let object_type = ObjectType::from_pack_code(*value.first()?)?;
    let mut content = Vec::with_capacity(len);
    ZlibDecoder::new(value.get(5..)?).take(len as u64 + 1).read_to_end(&mut content).ok()?;
    (content.len() == len && compute_oid(object_type, &content) == *oid).then(|| stored_value_at(object_type, &content, Compression::fast()))
}

// --- schema version ----------------------------------------------------------

/// Encoding version of OBJECTS values ([pack type code][content len u32 LE]
/// [zlib(content)] is schema 1). Bump on any layout change and add a
/// migration in check_schema_version. Pre-release encodings were never
/// deployed anywhere, so schema 1 is the first that can exist in stable
/// memory; the old layouts cannot be sniffed apart anyway (byte 1 of a
/// length-prefix-free value is the zlib magic 0x78, a valid length byte).
const SCHEMA_VERSION: u32 = 1;
const SCHEMA_KEY: &str = "schema";

pub fn init_schema_version() {
    crate::kv::set_bytes(SCHEMA_KEY, SCHEMA_VERSION.to_le_bytes().to_vec());
}

/// Run in post_upgrade: refuse to serve stable data written under a different
/// encoding - trapping here aborts the upgrade and leaves the old code
/// running, instead of misreading objects mid-request later.
pub fn check_schema_version() {
    let stored = crate::kv::get_bytes(SCHEMA_KEY).map(|b| u32::from_le_bytes(b.try_into().expect("schema marker is 4 bytes")));
    match stored {
        Some(v) if v == SCHEMA_VERSION => {}
        Some(v) => ic_cdk::trap(format!(
            "object store schema {v}, code expects {SCHEMA_VERSION}: migrate before upgrading"
        )),
        None if OBJECTS.with(|o| o.borrow().is_empty()) => init_schema_version(),
        None => ic_cdk::trap(
            "object store holds data without a schema marker (pre-release encoding): \
             reinstall and reseed",
        ),
    }
}

/// For tests, here and in the crates that test against this one: a commit
/// whose root tree holds one regular file `path` with `bytes`, on top of
/// `parent`, set as the repo's branch tip. The commit body is minimal (no
/// author): nothing here parses more than `tree` and `parent`.
#[cfg(any(test, feature = "testing"))]
pub fn commit_file_for_tests(repo: &str, path: &str, bytes: &[u8], parent: Option<Oid>) -> Oid {
    let blob = put_object(ObjectType::Blob, bytes);
    let mut root = Vec::new();
    root.extend_from_slice(format!("100644 {path}\0").as_bytes());
    root.extend_from_slice(blob.as_slice());
    let tree = put_object(ObjectType::Tree, &root);
    let parent = parent.map_or(String::new(), |p| format!("parent {}\n", oid_hex(&p)));
    let commit = format!("tree {}\n{parent}\n{}\n", oid_hex(&tree), bytes.len());
    let oid = put_object(ObjectType::Commit, commit.as_bytes());
    let branch = head_target(repo).expect("the repo exists");
    set_ref(repo, &branch, oid).expect("the ref is set");
    oid
}

#[cfg(test)]
mod tests {
    /// A stream made by hand whose first match reaches back past the
    /// start of the output: three bytes from one back, then "hello". zlib
    /// refuses it ("invalid distance too far back"); the inflate here
    /// reads the three as zeros.
    const TOO_FAR_BACK: &str = "780103828cd49c9c7c00062f0215";
    const READ_HERE: &[u8] = b"\0\0\0hello";

    /// A stream is sound at its content's length and no other; one with
    /// a match from before the start is not, though it inflates here.
    #[test]
    fn a_stream_is_sound_as_zlib_reads_it() {
        for content in [&b""[..], b"x", &b"sound, sound, sound".repeat(5000)] {
            let value = stored_value(ObjectType::Blob, content);
            assert!(sound_zlib(&value[5..], content.len()));
            assert!(!sound_zlib(&value[5..], content.len() + 1));
            if let Some(short) = content.len().checked_sub(1) {
                assert!(!sound_zlib(&value[5..], short));
            }
        }
        let poisoned = hex::decode(TOO_FAR_BACK).unwrap();
        assert!(!sound_zlib(&poisoned, READ_HERE.len()));
        let (read, used) = inflate_metered(&poisoned, 8, &mut |_| Ok(())).unwrap();
        assert_eq!((read.as_slice(), used), (READ_HERE, poisoned.len()));
    }

    /// A value as a client's stream was once stored: type, length, the
    /// stream as sent.
    fn as_sent(object_type: ObjectType, len: usize, zlib: &[u8]) -> Vec<u8> {
        let mut value = vec![object_type as u8];
        value.extend_from_slice(&(len as u32).to_le_bytes());
        value.extend_from_slice(zlib);
        value
    }

    /// The walk replaces the stream git refuses with one deflated here, of
    /// the same content, and leaves every other value as it is, byte for
    /// byte: a sound client's stream, a sound one whose content is not its
    /// oid's (the walk reads streams, not oids), and one git refuses whose
    /// content is not its oid's either, which it names. It goes a page at
    /// a time and says where the next starts, until the last, whether a
    /// page ends at its budget or where it is told to stop between two
    /// objects; walked again, it finds nothing new.
    #[test]
    fn the_walk_restreams_what_git_refuses_and_nothing_else() {
        let poisoned = oid_of(ObjectType::Blob, READ_HERE);
        put_stored(poisoned, as_sent(ObjectType::Blob, READ_HERE.len(), &hex::decode(TOO_FAR_BACK).unwrap()));
        let mut kept = Vec::new();
        for i in 0..20u32 {
            let oid = put_object(ObjectType::Blob, format!("object {i}").repeat(i as usize).as_bytes());
            kept.push((oid, get_object_stored(&oid).unwrap().zlib().to_vec()));
        }
        // A client's sound stream, of another level.
        let content = b"a client's stream".repeat(30);
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::none());
        enc.write_all(&content).unwrap();
        let client = oid_of(ObjectType::Blob, &content);
        put_stored(client, as_sent(ObjectType::Blob, content.len(), &enc.finish().unwrap()));
        kept.push((client, get_object_stored(&client).unwrap().zlib().to_vec()));
        // Values whose content is not their oid's: a sound stream, and
        // one git refuses.
        let liar = oid_of(ObjectType::Blob, b"what it claims");
        put_stored(liar, stored_value(ObjectType::Blob, b"what it holds"));
        kept.push((liar, get_object_stored(&liar).unwrap().zlib().to_vec()));
        let broken = oid_of(ObjectType::Blob, b"hello");
        put_stored(broken, as_sent(ObjectType::Blob, READ_HERE.len(), &hex::decode(TOO_FAR_BACK).unwrap()));
        kept.push((broken, get_object_stored(&broken).unwrap().zlib().to_vec()));
        // One that says it is more than an object may be: the stream
        // git refuses, under a length past the most.
        let large = oid_of(ObjectType::Blob, b"large");
        put_stored(large, as_sent(ObjectType::Blob, crate::pack::MAX_OBJECT as usize + 1, &hex::decode(TOO_FAR_BACK).unwrap()));
        kept.push((large, get_object_stored(&large).unwrap().zlib().to_vec()));

        let mut walked = Restreamed::default();
        let mut after = None;
        let mut pages = 0;
        let mut asked = 0;
        // Told to stop at every third object it asks about.
        let mut more = || {
            asked += 1;
            asked % 3 != 0
        };
        loop {
            let page = restream_page(after.as_ref(), 200, &mut more);
            pages += 1;
            walked.checked += page.checked;
            walked.restreamed.extend(page.restreamed);
            walked.unreadable.extend(page.unreadable);
            walked.too_large.extend(page.too_large);
            match page.next {
                Some(next) => after = Some(parse_oid(&next).unwrap()),
                None => break,
            }
        }
        assert!(pages > 3, "{pages} pages");
        assert_eq!(walked.checked, 25);
        assert_eq!(
            (walked.restreamed, walked.unreadable, walked.too_large),
            (vec![oid_hex(&poisoned)], vec![oid_hex(&broken)], vec![oid_hex(&large)])
        );
        let stored = get_object_stored(&poisoned).unwrap();
        assert!(sound_zlib(stored.zlib(), READ_HERE.len()));
        assert_eq!(stored.zlib(), &stored_value_at(ObjectType::Blob, READ_HERE, Compression::fast())[5..]);
        assert_eq!(get_object_parsed(&poisoned), Some((ObjectType::Blob, READ_HERE.to_vec())));
        for (oid, zlib) in &kept {
            assert_eq!(get_object_stored(oid).unwrap().zlib(), zlib.as_slice());
        }
        // Told to stop at once: one object, and where the next starts.
        let first = restream_page(None, usize::MAX, &mut || false);
        assert_eq!(first.checked, 1);
        let second = restream_page(Some(&parse_oid(first.next.as_ref().unwrap()).unwrap()), 1, &mut || true);
        assert_eq!(second.checked, 1);
        assert!(second.next.is_some() && second.next != first.next);
        let again = restream_page(None, usize::MAX, &mut || true);
        assert_eq!((again.checked, again.restreamed.len(), again.unreadable.len(), again.next), (25, 0, 1, None));
    }

    /// A commit's parents are read off its first lines, the same as a
    /// whole read of it finds them, however long its message.
    #[test]
    fn a_commit_s_parents_are_read_off_its_first_lines() {
        let tree = put_object(ObjectType::Tree, b"");
        let hex = oid_hex(&tree);
        let root = put_object(ObjectType::Commit, format!("tree {hex}\nauthor a <a> 1 +0000\n\nroot\n").as_bytes());
        let one = put_object(ObjectType::Commit, format!("tree {hex}\nparent {}\n\none\n", oid_hex(&root)).as_bytes());
        let message = "a".repeat(8 << 20);
        let merge = format!("tree {hex}\nparent {}\nparent {}\ncommitter c <c> 2 +0000\n\n{message}\n", oid_hex(&root), oid_hex(&one));
        let merge = put_object(ObjectType::Commit, merge.as_bytes());
        for c in [root, one, merge] {
            let stored = get_object_stored(&c).unwrap();
            assert_eq!(stored.parents(), Some(crate::object::commit_refs(&stored.content()).unwrap().parents));
        }
        assert_eq!(get_object_stored(&merge).unwrap().parents(), Some(vec![root, one]));
        assert_eq!(get_object_stored(&tree).unwrap().parents(), None, "no tree line");
    }

    use super::*;
    use ic_git_types::labels::MAX_LABEL;

    #[test]
    fn repo_names_map_to_lower_kebab_labels() {
        for (name, label) in [
            ("ic-git", "ic-git"),
            ("My_App", "my-app"),
            ("app.v2", "app-v2"),
            ("a__b..c", "a-b-c"),
            ("_lead-", "lead"),
            ("X", "x"),
        ] {
            assert_eq!(repo_label(name).unwrap(), label, "{name}");
        }
        assert!(repo_label("_").is_err());
        assert!(repo_label("--").is_err());
        assert!(repo_label(&"a".repeat(MAX_LABEL)).is_ok());
        assert!(repo_label(&"a".repeat(MAX_LABEL + 1)).is_err());
    }

    /// A repo name is at most MAX_REPO_NAME characters, and a refused one
    /// leaves no trace.
    #[test]
    fn repo_names_are_bounded() {
        // Both label as "a-b"; only the length differs.
        assert!(check_new_repo(&format!("a{}b", "_".repeat(MAX_REPO_NAME - 2))).is_ok());
        let long = format!("a{}b", "_".repeat(MAX_REPO_NAME - 1));
        assert!(create_repo(&long).unwrap_err().contains("at most"));
        assert!(!repo_exists(&long));
    }

    /// A label is taken by the first repo that maps to it; every other
    /// spelling of it is refused, and a refused name leaves no trace.
    #[test]
    fn a_repo_label_is_unique() {
        create_repo("my-app").unwrap();
        assert_eq!(label_holder("my-app").as_deref(), Some("my-app"));
        for clash in ["My_App", "my.app", "MY-APP", "my__app"] {
            let err = create_repo(clash).unwrap_err();
            assert!(err.contains("'my-app'"), "{clash}: {err}");
            assert!(!repo_exists(clash));
        }
        assert!(create_repo("my-app").unwrap_err().contains("already exists"));
        create_repo("Other.Thing").unwrap();
        assert_eq!(label_holder("other-thing").as_deref(), Some("Other.Thing"));
    }

    /// A tag's target is read off its first line, whatever follows it: a
    /// message of megabytes is not inflated to find it. A tag whose first
    /// line names no object has none.
    #[test]
    fn a_tags_target_is_read_off_its_first_line() {
        let target = put_object(ObjectType::Blob, b"tagged");
        let long = format!("object {}\ntype blob\ntag big\n\n{}", oid_hex(&target), "x".repeat(4 << 20));
        let tag = put_object(ObjectType::Tag, long.as_bytes());
        assert_eq!(get_object_stored(&tag).unwrap().tag_target(), Some(target));
        let late = put_object(ObjectType::Tag, format!("type blob\nobject {}\n", oid_hex(&target)).as_bytes());
        assert_eq!(get_object_stored(&late).unwrap().tag_target(), None);
        let short = put_object(ObjectType::Tag, b"object 12\n");
        assert_eq!(get_object_stored(&short).unwrap().tag_target(), None);
    }

    /// Ref names are held to git's own rules (check-ref-format), not only
    /// to the refs/ prefix.
    #[test]
    fn ref_names_are_the_ones_git_takes() {
        for ok in ["refs/heads/main", "refs/tags/v1.0", "refs/heads/feature/x-y_z", "refs/heads/a.b", "refs/heads/@x", "refs/heads/\u{e9}t\u{e9}"] {
            assert!(check_ref_name(ok).is_ok(), "{ok}");
        }
        let long = format!("refs/heads/{}", "a".repeat(MAX_REF_NAME));
        for bad in [
            "HEAD", "main", "refs/heads/", "refs/heads/x/", "refs/heads/x.", "refs//x", "refs/heads/.hidden",
            "refs/heads/x.lock", "refs/heads/a..b", "refs/heads/a@{1}", "refs/heads/a b", "refs/heads/a~1",
            "refs/heads/a^", "refs/heads/a:b", "refs/heads/a?", "refs/heads/a*", "refs/heads/a[", "refs/heads/a\\b",
            "refs/heads/a\nb", "refs/heads/a\x7fb", long.as_str(),
        ] {
            assert!(check_ref_name(bad).is_err(), "{bad:?}");
        }
    }

    /// An oid is refused when its hash shows a collision attack: the
    /// SHA-mbles chosen-prefix collision (crates/types' test vector), hashed
    /// as an oid's hasher hashes. Ordinary objects keep git's ids.
    #[test]
    fn an_oid_with_a_collision_attack_is_refused() {
        let shambles = include_bytes!("../../types/testdata/sha-mbles-1.bin");
        let mut h = sha1_checked::Sha1::new();
        sha1_checked::Digest::update(&mut h, &shambles[..]);
        assert!(checked_oid(h).unwrap_err().contains("collision"));
        assert_eq!(oid_hex(&oid_of(ObjectType::Blob, b"")), "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391");
        let metered = oid_of_metered(ObjectType::Tree, b"", &mut |_| Ok(())).unwrap();
        assert_eq!(oid_hex(&metered), "4b825dc642cb6eb9a060e54bf8d69288fbee4904");
    }

    #[test]
    fn object_roundtrip_and_oid() {
        let oid = put_object(ObjectType::Blob, b"hello");
        let canonical = get_object(&oid).unwrap();
        assert_eq!(canonical, b"blob 5\0hello");
        // The oid is the SHA-1 of the canonical form we reconstruct.
        let digest: [u8; 20] = sha1::Sha1::digest(&canonical).into();
        assert_eq!(digest.as_slice(), oid.as_slice());

        let (object_type, content) = get_object_parsed(&oid).unwrap();
        assert_eq!(object_type, ObjectType::Blob);
        assert_eq!(content, b"hello");
    }
}
