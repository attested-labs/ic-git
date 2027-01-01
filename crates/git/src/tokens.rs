//! Push tokens: the credential git presents over HTTPS, as the password in
//! the remote URL. A token is 16 random bytes, returned once when minted and
//! stored only as its sha256 (the TOKENS key). Each one authorizes pushes to
//! one repo until it expires or is revoked.
//!
//! Every token expires. The minter picks a lifetime in days (default
//! `DEFAULT_DAYS`, at most `MAX_DAYS`); a leaked token stops working on its
//! own, without anyone noticing the leak. Tokens minted before expiry
//! existed were rewritten as records with a grace period, and indexed, by a
//! one-time migration that mainnet has run; a bare repo name read now could
//! only have been written by a rolled-back wasm, and authorizes nothing.
//!
//! A token lasts only as long as its minter may write: when a writer is
//! removed, demoted, or hands the repo on, `revoke_unless` ends the tokens
//! they minted (a migrated token records no minter and runs out its grace).
//! A token that ends, by revocation or expiry, is kept on record for
//! `LATELY_NS` before the sweep drops it, so that a push taken in on it
//! while it authorized is still charged to its repo (`lately_of`).
//!
//! TOKENS is keyed by hash, which is what a push presents. The TOKEN_INDEX
//! map adds two secondary keys per record, `r\0<repo>\0<key>` and
//! `e\0<expires_ns, 20 digits>\0<key>`, so listing a repo and sweeping
//! the expired are range reads, not scans of every token on the canister.
//! Every write goes through `store_record` and `remove_key`, which keep the
//! two in step.
//!
//! Nothing here reads an amount of the map that one tenant controls in a
//! single message. A repo holds at most `MAX_LIVE_PER_REPO` live tokens,
//! and has had at most `MAX_LATELY_PER_REPO` in the last `LATELY_NS`, so
//! the map is bounded by the number of repos (each paid for); a sweep
//! removes at most `PURGE_BATCH` of the older ones per mint, which
//! outpaces the one token a mint adds.
//!
//! A token's id is the first 16 hex characters of its key. It names the
//! token without being it -- the key is a hash, and the id a prefix of the
//! hash -- so the list of a repo's tokens is public and a writer can revoke
//! one by id without holding the token.

use crate::store;
use crate::clock::now_ns;
use candid::{CandidType, Principal};
use serde::{Deserialize, Serialize};

pub const DEFAULT_DAYS: u32 = 30;
pub const MAX_DAYS: u32 = 365;
const DAY_NS: u64 = 86_400 * 1_000_000_000;
/// Hex characters of the key that make up a token's id: 64 bits.
pub const ID_LEN: usize = 16;
/// Live tokens one repo may hold at once. A person needs a handful (a
/// laptop, CI, a deploy script); the cap is what keeps one tenant from
/// growing the shared map without bound.
pub const MAX_LIVE_PER_REPO: usize = 20;
/// Expired tokens one sweep removes at most.
const PURGE_BATCH: usize = 64;
/// How long a token that stopped authorizing (revoked, ended by a
/// membership change, or expired) is kept on record before the sweep
/// drops it. A push the ingress filter took in on it while it authorized
/// may not have run yet (an ingress message runs within five minutes of
/// being sent, or not at all), and is the repo's to pay for, refused or
/// not (`lately_of`): its holder could otherwise send a burst of pushes,
/// revoke the token, and leave this canister paying for every one.
pub const LATELY_NS: u64 = 10 * 60 * 1_000_000_000;
/// Tokens one repo may have had in the last `LATELY_NS`, live or ended:
/// the records kept for the ended ones are read whenever the repo's tokens
/// are (`of_repo`), so minting and revoking in a loop grows them only so
/// far.
pub const MAX_LATELY_PER_REPO: usize = 3 * MAX_LIVE_PER_REPO;

/// A TOKENS value: JSON, so its first byte is '{'.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Stored {
    repo: String,
    /// `None` for a token minted before expiry existed: nobody recorded who
    /// minted it, or when.
    minted_by: Option<Principal>,
    created_ns: Option<u64>,
    expires_ns: u64,
    /// The SSH public key the token is bound to (canonical
    /// `ssh-ed25519 <base64>`), if any: a push with the token must then
    /// carry a certificate that key signed (signed_push.rs).
    #[serde(default)]
    key: Option<String>,
}

enum Entry {
    Stored(Stored),
    /// A record that does not decode, or a bare repo name (the format
    /// before expiry existed, which only a rolled-back wasm could write
    /// now). It authorizes nothing.
    Unreadable,
}

impl Entry {
    /// The repo this entry belongs to, expired or not.
    fn repo(self) -> Option<String> {
        match self {
            Entry::Stored(Stored { repo, .. }) => Some(repo),
            Entry::Unreadable => None,
        }
    }
}

fn parse(value: String) -> Entry {
    serde_json::from_str::<Stored>(&value).map_or(Entry::Unreadable, Entry::Stored)
}

fn repo_prefix(repo: &str) -> (String, String) {
    (format!("r\0{repo}\0"), format!("r\0{repo}\x01"))
}

fn index_keys(key: &str, s: &Stored) -> [String; 2] {
    [
        format!("{}{key}", repo_prefix(&s.repo).0),
        format!("e\0{:020}\0{key}", s.expires_ns),
    ]
}

/// The TOKENS key at the end of an index key.
fn key_of(index_key: &str) -> &str {
    index_key.rsplit('\0').next().unwrap_or_default()
}

/// Write a record and its index entries.
fn store_record(key: &str, s: &Stored) {
    if let Ok(json) = serde_json::to_string(s) {
        store::token_put(key, json);
        for k in index_keys(key, s) {
            store::token_index_put(k);
        }
    }
}

/// End a token now: its record is kept, expired, for the sweep to drop
/// `LATELY_NS` later. A record that does not decode is removed. Whether a
/// live token was ended (or a dead record removed).
fn end(key: &str) -> bool {
    let Some(value) = store::token_get(key) else {
        return false;
    };
    match parse(value) {
        Entry::Stored(mut s) => {
            let now = now_ns();
            if s.expires_ns <= now {
                return false;
            }
            remove_key(key);
            s.expires_ns = now;
            store_record(key, &s);
            true
        }
        Entry::Unreadable => remove_key(key),
    }
}

/// Remove a record and its index entries.
fn remove_key(key: &str) -> bool {
    let Some(value) = store::token_get(key) else {
        return false;
    };
    for k in indexed_as(key, &value) {
        store::token_index_remove(&k);
    }
    store::token_remove(key)
}

/// The index keys a record may have: exactly `index_keys` for a readable
/// one, and for an unreadable one whatever its `repo` and `expires_ns`
/// fields name where they are present -- the wasm that wrote it may have
/// indexed it, and an `r` entry left behind would never be swept. A bare
/// repo name is not JSON and has none.
fn indexed_as(key: &str, value: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(value) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(repo) = v.get("repo").and_then(|r| r.as_str()) {
        out.push(format!("{}{key}", repo_prefix(repo).0));
    }
    if let Some(e) = v.get("expires_ns").and_then(|e| e.as_u64()) {
        out.push(format!("e\0{e:020}\0{key}"));
    }
    out
}

fn stored(key: &str) -> Option<Stored> {
    match parse(store::token_get(key)?) {
        Entry::Stored(s) => Some(s),
        _ => None,
    }
}

/// A token as a writer sees it: never the token itself.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PushTokenInfo {
    pub id: String,
    pub repo: String,
    pub minted_by: Option<Principal>,
    pub created_ns: Option<u64>,
    pub expires_ns: u64,
    /// The bound SSH public key, if any. Public, like the rest of this.
    pub key: Option<String>,
}

fn info(key: &str, s: Stored) -> PushTokenInfo {
    PushTokenInfo {
        id: key[..ID_LEN].to_string(),
        repo: s.repo,
        minted_by: s.minted_by,
        created_ns: s.created_ns,
        expires_ns: s.expires_ns,
        key: s.key,
    }
}

/// A requested lifetime in days: `DEFAULT_DAYS` when unset, refused outside
/// 1..=`MAX_DAYS`.
pub fn lifetime(days: Option<u32>) -> Result<u32, String> {
    match days.unwrap_or(DEFAULT_DAYS) {
        d @ 1..=MAX_DAYS => Ok(d),
        _ => Err(format!("a push token lives 1 to {MAX_DAYS} days")),
    }
}

/// The canonical form of a key to bind, refused unless it is an
/// ssh-ed25519 public key.
pub fn bindable_key(key: Option<&str>) -> Result<Option<String>, String> {
    key.map(|k| crate::signed_push::parse_public_key(k).map(|k| k.text)).transpose()
}

/// Store a freshly minted token for `repo`, valid for `days` (default
/// `DEFAULT_DAYS`), bound to the SSH public key `key` if one is given.
/// Returns its info. Expired tokens are swept out first, so the map does
/// not grow with every token ever minted.
pub fn mint(
    repo: &str,
    token: &str,
    minted_by: Principal,
    days: Option<u32>,
    key: Option<&str>,
) -> Result<PushTokenInfo, String> {
    crate::transfer::check_unfrozen()?;
    let days = lifetime(days)?;
    let key = bindable_key(key)?;
    purge_expired();
    check_room(repo)?;
    let now = now_ns();
    let s = Stored {
        repo: repo.to_string(),
        minted_by: Some(minted_by),
        created_ns: Some(now),
        expires_ns: now.saturating_add(u64::from(days) * DAY_NS),
        key,
    };
    let id = store::token_key(token);
    store_record(&id, &s);
    Ok(info(&id, s))
}

/// What a token lets its holder do: push to `repo`, and only with a
/// certificate `key` signed when it is bound.
#[derive(Clone, Debug, PartialEq)]
pub struct Grant {
    pub repo: String,
    pub key: Option<String>,
}

/// What a presented token authorizes right now, if anything. An expired
/// token authorizes nothing, and neither does one whose minter fails
/// `may_write(repo, minter)`: a token lasts only as long as its minter may
/// write, however that access was lost (a membership change, or an operator
/// leaving the allowlist). A bare repo name (the format before expiry
/// existed, written now only by a rolled-back wasm) authorizes nothing: it
/// would otherwise authorize forever, unlisted and unswept.
pub fn authorize_if(token: &str, may_write: impl Fn(&str, &Principal) -> bool) -> Option<Grant> {
    match parse(store::token_get(&store::token_key(token))?) {
        Entry::Stored(s) => (now_ns() < s.expires_ns
            && s.minted_by.as_ref().is_none_or(|p| may_write(&s.repo, p)))
        .then_some(Grant { repo: s.repo, key: s.key }),
        Entry::Unreadable => None,
    }
}

/// Whether a presented token is one of `repo`'s that authorizes pushes or
/// did until lately (`LATELY_NS`): a push the filter took in on it is the
/// repo's to pay for, refused or not. A token never minted for the repo,
/// or long gone, is not: no push on it was taken in, and charging the repo
/// for one would let anyone charge anyone.
pub fn lately_of(token: &str, repo: &str) -> bool {
    let Some(value) = store::token_get(&store::token_key(token)) else {
        return false;
    };
    match parse(value) {
        Entry::Stored(s) => s.repo == repo && now_ns() < s.expires_ns.saturating_add(LATELY_NS),
        Entry::Unreadable => false,
    }
}

/// The repo `authorize_if` grants, with every minter still a writer.
#[cfg(any(test, feature = "testing"))]
pub fn authorize(token: &str) -> Option<String> {
    authorize_if(token, |_, _| true).map(|g| g.repo)
}

/// The repo a token belongs to, expired or not: who may revoke it.
pub fn repo_of(token: &str) -> Option<String> {
    parse(store::token_get(&store::token_key(token))?).repo()
}

pub fn revoke(token: &str) -> bool {
    end(&store::token_key(token))
}

/// Refused when `repo` already holds `MAX_LIVE_PER_REPO` live tokens, or
/// has had `MAX_LATELY_PER_REPO` in the last `LATELY_NS`.
/// `create_push_token` asks before paying for randomness; `mint` asks again.
pub fn check_room(repo: &str) -> Result<(), String> {
    let now = now_ns();
    let tokens = of_repo(repo);
    let live = tokens.iter().filter(|(_, s)| now < s.expires_ns).count();
    if live >= MAX_LIVE_PER_REPO {
        return Err(format!(
            "{repo} already has {MAX_LIVE_PER_REPO} live push tokens; revoke one first"
        ));
    }
    let lately = tokens.iter().filter(|(_, s)| now < s.expires_ns.saturating_add(LATELY_NS)).count();
    if lately >= MAX_LATELY_PER_REPO {
        return Err(format!(
            "{repo} has had {MAX_LATELY_PER_REPO} push tokens in the last ten minutes; mint another in a few minutes"
        ));
    }
    Ok(())
}

/// Every token of `repo`, expired or not, as (key, record). Bounded: the
/// repo's live tokens are capped, and its expired ones are swept.
fn of_repo(repo: &str) -> Vec<(String, Stored)> {
    let (start, end) = repo_prefix(repo);
    store::token_index_range(&start, &end, usize::MAX)
        .iter()
        .filter_map(|ik| {
            let key = key_of(ik);
            stored(key).map(|s| (key.to_string(), s))
        })
        .collect()
}

/// The live tokens of `repo`, soonest to expire first.
pub fn list(repo: &str) -> Vec<PushTokenInfo> {
    let now = now_ns();
    let mut out: Vec<PushTokenInfo> = of_repo(repo)
        .into_iter()
        .filter(|(_, s)| now < s.expires_ns)
        .map(|(key, s)| info(&key, s))
        .collect();
    out.sort_by_key(|t| t.expires_ns);
    out
}

/// Revoke every token of `repo` whose minter fails `keep`: for after a
/// membership change, with `keep` asking whether the minter may still
/// write. Tokens from before expiry have no minter and are left to expire. Returns how
/// many were revoked.
pub fn revoke_unless(repo: &str, keep: impl Fn(&Principal) -> bool) -> usize {
    of_repo(repo)
        .into_iter()
        .filter(|(_, s)| s.minted_by.as_ref().is_some_and(|p| !keep(p)))
        .filter(|(key, _)| end(key))
        .count()
}

/// A record as another canister exported it (transfer.rs), indexed as it
/// was there: `indexed_as` is `index_keys` for a readable record and the
/// keys a dead one may have had.
pub fn import_record(key: &str, value: String) {
    for k in indexed_as(key, &value) {
        store::token_index_put(k);
    }
    store::token_put(key, value);
}

/// Refused unless `id` has the shape of a token id.
pub fn check_id(id: &str) -> Result<(), String> {
    if id.len() != ID_LEN || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("a token id is {ID_LEN} hex characters"));
    }
    Ok(())
}

/// The key and repo of the token with this id. Refused unless it names
/// exactly one token.
pub fn find_id(id: &str) -> Result<(String, String), String> {
    let (key, value) = one_record(id, "that id names more than one token; revoke it with the token itself")?;
    let repo = parse(value).repo().ok_or("that push token's record is unreadable")?;
    Ok((key, repo))
}

/// The (key, value) of the one record whose id is `id`; `ambiguous` is the
/// refusal when the id names more than one.
fn one_record(id: &str, ambiguous: &str) -> Result<(String, String), String> {
    check_id(id)?;
    let mut hits = store::token_entries(&id.to_ascii_lowercase()).into_iter();
    let hit = hits.next().ok_or("no push token with that id")?;
    if hits.next().is_some() {
        return Err(ambiguous.to_string());
    }
    Ok(hit)
}

pub fn revoke_key(key: &str) -> bool {
    end(key)
}

/// A record that can never authorize again: one that does not decode, or
/// a bare repo name (`Entry::Unreadable`). Neither is indexed, so no
/// listing shows it, and neither revoke can remove it: it has no repo to
/// check.
fn is_dead(e: &Entry) -> bool {
    matches!(e, Entry::Unreadable)
}

/// Ids of dead token records (`is_dead`), for an operator to purge. Only a
/// bug or a rollback leaves one; the scan reads the whole map, which the
/// per-repo cap bounds.
pub fn dead_ids() -> Vec<String> {
    store::token_entries("")
        .into_iter()
        .filter_map(|(key, value)| is_dead(&parse(value)).then(|| key[..ID_LEN].to_string()))
        .collect()
}

/// Remove the dead token record with this id (operators only, which the
/// caller checks). Refused for a live record -- revoke_push_token_id
/// removes those -- and unless the id names exactly one record. Index
/// entries the record names are removed with it (`remove_key`); any other
/// stale one is dropped by the expiry sweep or skipped by listings.
pub fn purge_dead(id: &str) -> Result<(), String> {
    let (key, value) = one_record(id, "that id names more than one token record")?;
    if !is_dead(&parse(value)) {
        return Err("that push token's record is live; revoke it with revoke_push_token_id".into());
    }
    remove_key(&key);
    Ok(())
}

/// Drop up to `PURGE_BATCH` tokens that expired `LATELY_NS` ago or more,
/// oldest expiry first, read off the front of the expiry index. Run on
/// every mint; a backlog drains over several mints rather than in one
/// message.
pub fn purge_expired() {
    let end = format!("e\0{:020}", now_ns().saturating_sub(LATELY_NS).saturating_add(1));
    for ik in store::token_index_range("e\0", &end, PURGE_BATCH) {
        remove_key(key_of(&ik));
        // Drop the entry itself too, in case it outlived its record: a stale
        // entry left here would hold a slot of every later sweep.
        store::token_index_remove(&ik);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::set_test_now;

    const T0: u64 = 1_000 * DAY_NS;

    fn alice() -> Principal {
        Principal::from_slice(&[9; 8])
    }

    #[test]
    fn a_token_authorizes_its_repo_until_it_expires() {
        set_test_now(T0);
        let t = mint("exp", "tok-exp", alice(), Some(2), None).unwrap();
        assert_eq!(t.expires_ns, T0 + 2 * DAY_NS);
        assert_eq!(t.minted_by, Some(alice()));
        assert_eq!(authorize("tok-exp").as_deref(), Some("exp"));
        set_test_now(T0 + 2 * DAY_NS - 1);
        assert_eq!(authorize("tok-exp").as_deref(), Some("exp"));
        set_test_now(T0 + 2 * DAY_NS);
        assert_eq!(authorize("tok-exp"), None);
        // Still revocable, and gone from the listing.
        assert_eq!(repo_of("tok-exp").as_deref(), Some("exp"));
        assert!(list("exp").is_empty());
        set_test_now(T0);
    }

    #[test]
    fn lifetime_defaults_and_is_bounded() {
        set_test_now(T0);
        let t = mint("life", "tok-life", alice(), None, None).unwrap();
        assert_eq!(t.expires_ns, T0 + u64::from(DEFAULT_DAYS) * DAY_NS);
        assert!(mint("life", "tok-zero", alice(), Some(0), None).is_err());
        assert!(mint("life", "tok-long", alice(), Some(MAX_DAYS + 1), None).is_err());
        assert!(mint("life", "tok-max", alice(), Some(MAX_DAYS), None).is_ok());
        assert_eq!(authorize("tok-zero"), None);
    }

    #[test]
    fn listing_shows_live_tokens_of_one_repo_by_id() {
        set_test_now(T0);
        let a = mint("lst", "tok-a", alice(), Some(5), None).unwrap();
        let b = mint("lst", "tok-b", alice(), Some(1), None).unwrap();
        mint("other", "tok-c", alice(), Some(1), None).unwrap();
        let ids: Vec<String> = list("lst").into_iter().map(|t| t.id).collect();
        assert_eq!(ids, vec![b.id.clone(), a.id.clone()]);
        assert_eq!(a.id, store::token_key("tok-a")[..ID_LEN]);
        // Revoke by id: the token stops working.
        let (key, repo) = find_id(&a.id).unwrap();
        assert_eq!(repo, "lst");
        assert!(revoke_key(&key));
        assert_eq!(authorize("tok-a"), None);
        assert_eq!(list("lst").len(), 1, "gone from the listing");
        assert!(find_id("not-hex").is_err());
    }

    #[test]
    fn minting_sweeps_expired_tokens() {
        set_test_now(T0);
        mint("swp", "tok-old", alice(), Some(1), None).unwrap();
        set_test_now(T0 + 2 * DAY_NS);
        mint("swp", "tok-new", alice(), Some(1), None).unwrap();
        assert_eq!(repo_of("tok-old"), None);
        assert_eq!(authorize("tok-new").as_deref(), Some("swp"));
        set_test_now(T0);
    }

    fn bob() -> Principal {
        Principal::from_slice(&[10; 8])
    }

    /// The index follows every write: a repo lists only its own tokens, a
    /// revoked token is indexed by its new expiry (now), and the sweep
    /// removes exactly the ones that expired `LATELY_NS` ago.
    #[test]
    fn the_index_follows_mint_revoke_and_sweep() {
        set_test_now(T0);
        mint("idx", "tok-1", alice(), Some(1), None).unwrap();
        mint("idx", "tok-2", alice(), Some(3), None).unwrap();
        mint("idx-other", "tok-3", alice(), Some(1), None).unwrap();
        assert_eq!(list("idx").len(), 2);
        assert_eq!(list("idx-other").len(), 1);
        assert!(revoke("tok-2"));
        assert_eq!(list("idx").len(), 1);
        assert_eq!(store::token_index_range("", "\u{7f}", usize::MAX).len(), 6);
        assert_eq!(store::token_index_range("e\0", &format!("e\0{:020}", T0 + 1), usize::MAX).len(), 1);
        set_test_now(T0 + LATELY_NS);
        purge_expired();
        assert_eq!(repo_of("tok-2"), None, "the revoked one, once lately is past");
        assert_eq!(repo_of("tok-1").as_deref(), Some("idx"));
        set_test_now(T0 + DAY_NS + LATELY_NS);
        purge_expired();
        assert_eq!(repo_of("tok-1"), None);
        assert_eq!(repo_of("tok-3"), None);
        assert!(store::token_index_range("", "\u{7f}", usize::MAX).is_empty());
        set_test_now(T0);
    }

    /// A membership change revokes the tokens of minters who may no longer
    /// write; others' tokens, and tokens from before expiry (no minter), stay.
    #[test]
    fn revoke_unless_drops_only_the_named_minters_tokens() {
        set_test_now(T0);
        mint("mem", "tok-alice", alice(), Some(5), None).unwrap();
        mint("mem", "tok-bob", bob(), Some(5), None).unwrap();
        mint("mem-other", "tok-alice-2", alice(), Some(5), None).unwrap();
        let old = Stored { repo: "mem".into(), minted_by: None, created_ns: None, expires_ns: T0 + DAY_NS, key: None };
        store_record(&store::token_key("tok-old"), &old);
        assert_eq!(revoke_unless("mem", |p| *p != alice()), 1);
        assert_eq!(authorize("tok-alice"), None);
        assert_eq!(authorize("tok-bob").as_deref(), Some("mem"));
        assert_eq!(authorize("tok-old").as_deref(), Some("mem"));
        // Another repo's token by the same minter is untouched.
        assert_eq!(authorize("tok-alice-2").as_deref(), Some("mem-other"));
    }

    /// A narrower push policy revokes, as it is saved, the tokens of every
    /// minter it drops, and only theirs: an operator (by the canister's own
    /// rule) keeps theirs, and saving the same writers again revokes nothing.
    /// The tenancy changes that narrow it are tested against this in the
    /// canister crate.
    #[test]
    fn a_narrower_push_policy_revokes_the_dropped_writers_tokens() {
        use crate::mirror::{set_push_policy, PushPolicy};
        set_test_now(T0);
        let (owner, w1, w2, op) = (alice(), bob(), Principal::from_slice(&[11; 8]), Principal::from_slice(&[13; 8]));
        let policy = |writers: &[Principal]| PushPolicy {
            writers: writers.to_vec(),
            require_signed_push: false,
            payer: None,
        };
        let is_op = |p: &Principal| *p == op;
        crate::store::create_repo("acl").unwrap();
        set_push_policy("acl", 1, policy(&[owner, w1, w2]), is_op);
        mint("acl", "tok-owner", owner, None, None).unwrap();
        mint("acl", "tok-w1", w1, None, None).unwrap();
        mint("acl", "tok-w2", w2, None, None).unwrap();
        mint("acl", "tok-op", op, None, None).unwrap();

        set_push_policy("acl", 2, policy(&[owner, w2]), is_op);
        assert_eq!(authorize("tok-w1"), None);
        assert_eq!(authorize("tok-w2").as_deref(), Some("acl"));
        assert_eq!(authorize("tok-owner").as_deref(), Some("acl"));
        assert_eq!(authorize("tok-op").as_deref(), Some("acl"), "an operator keeps theirs");

        set_push_policy("acl", 3, policy(&[w2]), is_op);
        assert_eq!(authorize("tok-owner"), None);
        assert_eq!(authorize("tok-w2").as_deref(), Some("acl"));
        set_push_policy("acl", 4, policy(&[w2]), |_| false);
        assert_eq!(authorize("tok-op").as_deref(), Some("acl"), "unchanged writers revoke nothing");
    }

    /// A repo holds at most MAX_LIVE_PER_REPO live tokens; revoking one or
    /// letting one expire makes room again, and other repos are unaffected.
    #[test]
    fn live_tokens_per_repo_are_capped() {
        set_test_now(T0);
        for i in 0..MAX_LIVE_PER_REPO {
            mint("cap", &format!("tok-cap-{i}"), alice(), Some(1 + (i == 0) as u32 * 9), None).unwrap();
        }
        let err = mint("cap", "tok-over", alice(), None, None).unwrap_err();
        assert!(err.contains("revoke one first"), "{err}");
        assert!(check_room("cap").is_err());
        assert!(mint("cap-other", "tok-elsewhere", alice(), None, None).is_ok());
        assert!(revoke("tok-cap-1"));
        assert!(mint("cap", "tok-over", alice(), None, None).is_ok());
        // All but tok-cap-0 expire after a day, which frees their slots.
        set_test_now(T0 + DAY_NS);
        assert!(check_room("cap").is_ok());
        assert!(mint("cap", "tok-later", alice(), None, None).is_ok());
        set_test_now(T0);
    }

    /// Minting and revoking in a loop is bounded: a repo has had at most
    /// MAX_LATELY_PER_REPO tokens in the last LATELY_NS.
    #[test]
    fn a_repo_has_had_only_so_many_tokens_lately() {
        set_test_now(T0);
        for i in 0..MAX_LATELY_PER_REPO {
            mint("churn", &format!("tok-churn-{i}"), alice(), None, None).unwrap();
            assert!(revoke(&format!("tok-churn-{i}")));
        }
        let err = mint("churn", "tok-churn-over", alice(), None, None).unwrap_err();
        assert!(err.contains("in the last ten minutes"), "{err}");
        assert!(mint("churn-other", "tok-churn-elsewhere", alice(), None, None).is_ok());
        set_test_now(T0 + LATELY_NS);
        assert!(mint("churn", "tok-churn-over", alice(), None, None).is_ok());
        set_test_now(T0);
    }

    /// A sweep removes at most PURGE_BATCH expired tokens, oldest first; a
    /// backlog drains over several mints.
    #[test]
    fn a_sweep_is_bounded() {
        set_test_now(T0);
        let n = PURGE_BATCH + 10;
        for i in 0..n {
            // Spread over repos to stay under the per-repo cap.
            mint(&format!("sw{}", i / MAX_LIVE_PER_REPO), &format!("tok-sw-{i}"), alice(), Some(1), None).unwrap();
        }
        set_test_now(T0 + DAY_NS + LATELY_NS);
        purge_expired();
        let left = (0..n).filter(|i| repo_of(&format!("tok-sw-{i}")).is_some()).count();
        assert_eq!(left, 10);
        purge_expired();
        assert!((0..n).all(|i| repo_of(&format!("tok-sw-{i}")).is_none()));
        set_test_now(T0);
    }

    /// A token of a repo is that repo's for `LATELY_NS` after it stops
    /// authorizing, however it stopped; another repo's, or one never
    /// minted, is not.
    #[test]
    fn a_token_is_its_repos_until_lately() {
        set_test_now(T0);
        mint("lt", "tok-lt-r", alice(), Some(1), None).unwrap();
        mint("lt", "tok-lt-e", alice(), Some(1), None).unwrap();
        mint("lt", "tok-lt-m", bob(), Some(5), None).unwrap();
        assert!(lately_of("tok-lt-r", "lt") && !lately_of("tok-lt-r", "lt-other") && !lately_of("tok-never", "lt"));
        assert!(revoke("tok-lt-r"));
        assert_eq!(authorize("tok-lt-r"), None);
        assert_eq!(revoke_unless("lt", |p| *p != bob()), 1);
        assert_eq!(authorize("tok-lt-m"), None);
        set_test_now(T0 + LATELY_NS - 1);
        assert!(lately_of("tok-lt-r", "lt") && lately_of("tok-lt-m", "lt"));
        set_test_now(T0 + LATELY_NS);
        assert!(!lately_of("tok-lt-r", "lt") && !lately_of("tok-lt-m", "lt"));
        // Expired: the same, from its expiry.
        set_test_now(T0 + DAY_NS);
        assert_eq!(authorize("tok-lt-e"), None);
        assert!(lately_of("tok-lt-e", "lt"));
        set_test_now(T0 + DAY_NS + LATELY_NS);
        assert!(!lately_of("tok-lt-e", "lt"));
        set_test_now(T0);
    }

    /// A token stops authorizing once its minter may no longer write, even
    /// when no membership change swept it (an operator leaving the allowlist).
    #[test]
    fn a_token_needs_a_minter_who_may_still_write() {
        set_test_now(T0);
        mint("mw", "tok-mw", alice(), None, None).unwrap();
        assert_eq!(authorize_if("tok-mw", |_, p| *p == alice()).map(|g| g.repo).as_deref(), Some("mw"));
        assert_eq!(authorize_if("tok-mw", |_, p| *p != alice()), None);
    }

    /// A token can be bound to an ssh-ed25519 key, which its grant carries
    /// and its listing shows; anything else is refused at mint.
    #[test]
    fn a_token_can_be_bound_to_an_ssh_key() {
        set_test_now(T0);
        const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKX+WM3RHsIaqzeD1rg3zUF4Y9Py92QmWG7n+3f2051F";
        let t = mint("bound", "tok-bound", alice(), None, Some(&format!("{KEY} me@laptop"))).unwrap();
        // Stored canonical: the comment is dropped.
        assert_eq!(t.key.as_deref(), Some(KEY));
        assert_eq!(list("bound")[0].key.as_deref(), Some(KEY));
        let g = authorize_if("tok-bound", |_, _| true).unwrap();
        assert_eq!((g.repo.as_str(), g.key.as_deref()), ("bound", Some(KEY)));
        let plain = authorize_if(&{ mint("bound", "tok-plain", alice(), None, None).unwrap(); "tok-plain".to_string() }, |_, _| true);
        assert_eq!(plain.unwrap().key, None);
        assert!(mint("bound", "tok-rsa", alice(), None, Some("ssh-rsa AAAAB3NzaC1yc2E x")).is_err());
        assert!(authorize("tok-rsa").is_none());
    }

    #[test]
    fn an_unreadable_record_authorizes_nothing() {
        let key = store::token_key("tok-bad");
        store::token_put(&key, "{\"repo\":\"bad\"}".to_string());
        assert_eq!(authorize("tok-bad"), None);
    }

    /// An unreadable record is dead: listed and purged by id; a live one
    /// cannot be purged that way, and revoke still refuses the dead one.
    #[test]
    fn an_unreadable_record_can_be_purged_and_only_that() {
        set_test_now(T0);
        let bad = store::token_key("tok-corrupt");
        store::token_put(&bad, "{\"not\":\"a record\"}".to_string());
        let good = mint("pur", "tok-good", alice(), None, None).unwrap();
        let id = bad[..ID_LEN].to_string();
        assert!(dead_ids().contains(&id));
        assert!(!dead_ids().contains(&good.id));
        assert!(find_id(&id).unwrap_err().contains("unreadable"));
        assert!(purge_dead(&good.id).unwrap_err().contains("live"));
        assert!(purge_dead("zz").is_err());
        purge_dead(&id).unwrap();
        assert!(store::token_get(&bad).is_none());
        assert!(!dead_ids().contains(&id));
        assert!(purge_dead(&id).unwrap_err().contains("no push token"));
        // The readable one is untouched.
        assert_eq!(authorize("tok-good").as_deref(), Some("pur"));
    }

    /// A bare repo name (the format before expiry existed, which only a
    /// rolled-back wasm could write now) authorizes nothing, and is dead:
    /// listed and purgeable.
    #[test]
    fn a_bare_repo_name_is_dead() {
        set_test_now(T0);
        let bare = store::token_key("tok-bare");
        store::token_put(&bare, "old".to_string());
        assert_eq!(authorize("tok-bare"), None);
        assert_eq!(repo_of("tok-bare"), None);
        let id = bare[..ID_LEN].to_string();
        assert!(dead_ids().contains(&id));
        purge_dead(&id).unwrap();
        assert!(store::token_get(&bare).is_none());
    }

    /// An unreadable record that another wasm indexed loses its index
    /// entries when purged, so no `r` entry is stranded.
    #[test]
    fn purging_an_indexed_unreadable_record_drops_its_index_entries() {
        set_test_now(T0);
        let key = store::token_key("tok-idx-bad");
        let e = T0 + DAY_NS;
        store::token_put(&key, format!("{{\"repo\":\"pix\",\"expires_ns\":{e},\"minted_by\":7}}"));
        let r = format!("r\0pix\0{key}");
        let x = format!("e\0{e:020}\0{key}");
        store::token_index_put(r.clone());
        store::token_index_put(x.clone());
        purge_dead(&key[..ID_LEN]).unwrap();
        assert!(store::token_index_range(&r, "r\0pix\x01", usize::MAX).is_empty());
        assert!(!store::token_index_range("e\0", "e\x01", usize::MAX).contains(&x));
    }
}
