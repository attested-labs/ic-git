//! What a site host keeps in stable memory: the bodies of its blobs, raw,
//! in pieces of one chunk (`ic_git_serve::CHUNK`), so a chunk's answer is
//! one read and no inflate; what it knows of each blob; and the commits
//! it serves and is certifying, with the pages staged for the next.

use candid::{CandidType, Principal};
use ic_git_serve::host::Page;
use ic_git_serve::{chunk_count, chunk_span};
use ic_stable_structures::memory_manager::{MemoryId, MemoryManager, VirtualMemory};
use ic_stable_structures::{DefaultMemoryImpl, StableBTreeMap};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use std::cell::RefCell;

type Memory = VirtualMemory<DefaultMemoryImpl>;

/// The largest blob a site host takes: the largest object the git
/// canister holds (ic_git_serve::MAX_OBJECT), 36 chunks. `put` reads a
/// blob whole to check its id in the update that completes it, which a
/// blob this size fits; one of the `MAX_CHUNKS` the gateway would read
/// for an answer would not, and the git canister holds none.
pub const MAX_BLOB: u64 = ic_git_serve::MAX_OBJECT;

/// The most pages a commit may have. The certification runs in steps, so
/// this bounds the heap, not a message: each page is a few entries.
pub const MAX_PAGES: usize = 100_000;

thread_local! {
    static MEMORY: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));
    /// `state`: the saved `State`.
    static META: RefCell<StableBTreeMap<String, Vec<u8>, Memory>> =
        RefCell::new(StableBTreeMap::init(MEMORY.with(|m| m.borrow().get(MemoryId::new(0)))));
    /// A blob's id to its `Blob`.
    static BLOBS: RefCell<StableBTreeMap<Vec<u8>, Vec<u8>, Memory>> =
        RefCell::new(StableBTreeMap::init(MEMORY.with(|m| m.borrow().get(MemoryId::new(1)))));
    /// A blob's id and a chunk's number (big-endian) to the chunk's bytes.
    static CHUNKS: RefCell<StableBTreeMap<Vec<u8>, Vec<u8>, Memory>> =
        RefCell::new(StableBTreeMap::init(MEMORY.with(|m| m.borrow().get(MemoryId::new(2)))));
}

/// What a site host knows of a blob.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Blob {
    pub size: u64,
    /// The SHA-256 of each chunk it has, empty for one it lacks: the body
    /// hash each chunk's answer is certified with.
    pub hashes: Vec<ByteBuf>,
    /// Every chunk is here, and the blob's id was checked over them.
    pub complete: bool,
}

/// A commit a site host serves, or is certifying to serve.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub repo: String,
    pub commit: String,
    pub pages: Vec<Page>,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The canister that installed this one, and that sent the commit
    /// served: the git canister.
    pub git_canister: Option<Principal>,
    pub live: Option<Release>,
    pub next: Option<Release>,
    pub staged: Vec<Page>,
    pub error: Option<String>,
}

pub fn state() -> State {
    META.with(|m| m.borrow().get(&"state".to_string()))
        .map(|b| candid::decode_one(&b).expect("the saved state decodes"))
        .unwrap_or_default()
}

pub fn save(s: &State) {
    let bytes = candid::encode_one(s).expect("the state encodes");
    META.with(|m| m.borrow_mut().insert("state".to_string(), bytes));
}

fn chunk_key(oid: &[u8], chunk: u32) -> Vec<u8> {
    let mut k = oid.to_vec();
    k.extend_from_slice(&chunk.to_be_bytes());
    k
}

pub fn blob(oid: &[u8]) -> Option<Blob> {
    BLOBS.with(|b| b.borrow().get(&oid.to_vec())).map(|v| candid::decode_one(&v).expect("a blob's record decodes"))
}

fn save_blob(oid: &[u8], b: &Blob) {
    BLOBS.with(|m| m.borrow_mut().insert(oid.to_vec(), candid::encode_one(b).expect("a blob's record encodes")));
}

/// Whether the blob is here whole, at `size`.
pub fn has(oid: &[u8], size: u64) -> bool {
    blob(oid).is_some_and(|b| b.complete && b.size == size)
}

/// The bytes of chunk `chunk` of a blob.
pub fn chunk(oid: &[u8], chunk: u32) -> Option<Vec<u8>> {
    CHUNKS.with(|c| c.borrow().get(&chunk_key(oid, chunk)))
}

/// Take chunk `put.chunk` of a blob: `Ok(true)` once the blob is whole,
/// its id checked over every chunk. A chunk sent again is taken again; a
/// blob whose bytes are not its id is dropped, whole.
pub fn put(put: ic_git_serve::host::Put) -> Result<bool, String> {
    let oid = put.oid.as_slice();
    if oid.len() != 20 {
        return Err("a blob's id is 20 bytes".into());
    }
    if put.size > MAX_BLOB {
        return Err(format!("a blob of {} bytes is past the {MAX_BLOB} a site host serves", put.size));
    }
    let n = chunk_count(put.size as usize);
    let i = put.chunk as usize;
    if i >= n {
        return Err(format!("a blob of {} bytes has {n} chunks; {i} is past them", put.size));
    }
    let span = chunk_span(put.size as usize, i);
    if put.bytes.len() != span.len() {
        return Err(format!("chunk {i} of a blob of {} bytes is {} bytes, not {}", put.size, span.len(), put.bytes.len()));
    }
    let mut b = match blob(oid) {
        Some(b) if b.complete && b.size == put.size => return Ok(true),
        Some(b) if b.size == put.size => b,
        Some(_) => {
            drop_blob(oid);
            fresh(put.size, n)
        }
        None => fresh(put.size, n),
    };
    b.hashes[i] = ByteBuf::from(Sha256::digest(&put.bytes).to_vec());
    CHUNKS.with(|c| c.borrow_mut().insert(chunk_key(oid, put.chunk), put.bytes.into_vec()));
    if b.hashes.iter().any(|h| h.is_empty()) {
        save_blob(oid, &b);
        return Ok(false);
    }
    let id = git_id(oid, put.size, n)?;
    if id.as_slice() != oid {
        save_blob(oid, &b);
        drop_blob(oid);
        return Err(format!("the bytes sent are blob {}, not {}", hex::encode(id), hex::encode(oid)));
    }
    b.complete = true;
    save_blob(oid, &b);
    Ok(true)
}

fn fresh(size: u64, n: usize) -> Blob {
    Blob { size, hashes: vec![ByteBuf::new(); n], complete: false }
}

/// The git id of the blob held under `oid`, over its chunks.
fn git_id(oid: &[u8], size: u64, n: usize) -> Result<[u8; 20], String> {
    let mut h = sha1_checked::Sha1::new();
    sha1_checked::Digest::update(&mut h, format!("blob {size}\0").as_bytes());
    for i in 0..n {
        let bytes = chunk(oid, i as u32).ok_or("a chunk went missing")?;
        sha1_checked::Digest::update(&mut h, &bytes);
    }
    let r = h.try_finalize();
    if r.has_collision() {
        return Err("SHA-1 collision attack detected".into());
    }
    Ok((*r.hash()).into())
}

fn drop_blob(oid: &[u8]) {
    if let Some(b) = blob(oid) {
        CHUNKS.with(|c| {
            let mut c = c.borrow_mut();
            for i in 0..b.hashes.len() {
                c.remove(&chunk_key(oid, i as u32));
            }
        });
    }
    BLOBS.with(|m| m.borrow_mut().remove(&oid.to_vec()));
}

/// Drop every blob `keep` does not name: what a commit no longer serves
/// and no commit being certified will, and what a copy left unfinished.
pub fn keep_only(keep: &std::collections::BTreeSet<Vec<u8>>) -> usize {
    let gone: Vec<Vec<u8>> = BLOBS.with(|b| b.borrow().keys().filter(|k| !keep.contains(k)).collect());
    for oid in &gone {
        drop_blob(oid);
    }
    gone.len()
}

/// Drop these blobs.
pub fn forget(oids: &[Vec<u8>]) {
    for oid in oids {
        drop_blob(oid);
    }
}

/// The domains the site is served at, as the git canister last named
/// them (`set_domains`); kept beside the state, so a state saved before
/// them decodes as ever.
pub fn domains() -> Vec<String> {
    META.with(|m| m.borrow().get(&"domains".to_string()))
        .map(|b| candid::decode_one(&b).expect("the saved domains decode"))
        .unwrap_or_default()
}

pub fn save_domains(d: &[String]) {
    let bytes = candid::encode_one(d).expect("the domains encode");
    META.with(|m| m.borrow_mut().insert("domains".to_string(), bytes));
}

/// How many blobs are held, and their bytes.
pub fn held() -> (u64, u64) {
    BLOBS.with(|b| {
        b.borrow().iter().fold((0, 0), |(n, bytes), e| {
            let b: Blob = candid::decode_one(&e.value()).expect("a blob's record decodes");
            (n + 1, bytes + b.size)
        })
    })
}

#[cfg(test)]
pub fn reset_for_tests() {
    META.with(|m| m.borrow_mut().clear_new());
    BLOBS.with(|m| m.borrow_mut().clear_new());
    CHUNKS.with(|m| m.borrow_mut().clear_new());
}
