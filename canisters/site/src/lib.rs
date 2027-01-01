//! A site host (docs/LARGE_SITES.md, section 1): one ic-git site at an
//! origin of its own, `<id>.icp0.io`, where a page has its own storage,
//! service workers and wallet connections, with no sandbox.
//!
//! The git canister creates it, installs this module (which it carries:
//! one git canister release is one site host release), and is its only
//! controller. Only its controllers write: what it serves is what the git
//! canister copied there, which a certified `read_state` of its
//! controllers and module hash shows, and nothing in its init arguments
//! (which no module hash covers) decides who may write. It serves one
//! commit of one repo, the blobs of that commit's bundle, as the git
//! canister's `/site/` serves them (`ic_git_serve`), and says which at
//! `/.well-known/ic-git-site`. Its domains, which the git canister names,
//! are listed at `/.well-known/ic-domains`, where the IC's boundary nodes
//! read them, and the site is served at them as at its own host.

pub mod serve;
pub mod store;

use candid::{CandidType, Principal};
use ic_dev_kit_rs::http::{get_header, HttpRequest, HttpResponse};
use ic_git_serve::host::{manifest_hash, Commit, Put, Stage, Status};
use serde_bytes::ByteBuf;
use std::collections::BTreeSet;

fn controller() -> Result<(), String> {
    if ic_cdk::api::is_controller(&ic_cdk::api::msg_caller()) {
        Ok(())
    } else {
        Err("only a controller of this site host writes to it".into())
    }
}

thread_local! {
    /// When this module was installed or last upgraded, in ns: heap
    /// state, so each install sets it anew.
    static INSTALLED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[ic_cdk::init]
fn init() {
    store::save(&store::State { git_canister: Some(ic_cdk::api::msg_caller()), ..Default::default() });
    INSTALLED.with(|i| i.set(ic_cdk::api::time()));
    serve::restart();
}

#[ic_cdk::post_upgrade]
fn post_upgrade() {
    INSTALLED.with(|i| i.set(ic_cdk::api::time()));
    serve::restart();
}

/// Which signed messages this canister takes in, before it pays for them:
/// a controller's, and no one else's. A canister pays for every message
/// it accepts, by its bytes, whether or not the call then does anything,
/// and every write here is a controller's: until 2026-12 anyone could
/// send `put` 2 MiB, as often as the subnet took it, and the host paid
/// for each before `controller` refused it, until it froze. Its
/// controller is the git canister, whose calls no filter sees, so in
/// service nothing comes through here; its answers are queries, which do
/// not either. It saves cycles and decides nothing: every write checks
/// its caller as before.
#[ic_cdk::inspect_message]
fn inspect_message() {
    match controller() {
        Ok(()) => ic_cdk::api::accept_message(),
        Err(e) => ic_cdk::trap(e),
    }
}

#[ic_cdk::query]
fn http_request(req: HttpRequest) -> HttpResponse {
    serve::http_request(&req.url, &req.method, get_header(&req.headers, "range"))
}

/// Which of these blobs (id and size) it does not hold whole.
#[ic_cdk::query]
fn missing(blobs: Vec<(ByteBuf, u64)>) -> Vec<ByteBuf> {
    missing_of(blobs)
}

pub fn missing_of(blobs: Vec<(ByteBuf, u64)>) -> Vec<ByteBuf> {
    blobs.into_iter().filter(|(oid, size)| !store::has(oid, *size)).map(|(oid, _)| oid).collect()
}

/// A chunk of a blob: `Ok(true)` once the blob is whole.
#[ic_cdk::update]
fn put(p: Put) -> Result<bool, String> {
    controller()?;
    store::put(p)
}

/// Pages for the next commit: how many are staged now.
#[ic_cdk::update]
fn stage(s: Stage) -> Result<u32, String> {
    controller()?;
    stage_pages(s)
}

/// Serve the commit staged: `Ok(true)` if it is served on return, and
/// otherwise once its certification's steps are done.
#[ic_cdk::update]
fn commit(c: Commit) -> Result<bool, String> {
    controller()?;
    commit_staged(ic_cdk::api::msg_caller(), c)
}

/// Serve nothing, and hold nothing: what the git canister sends when the
/// site serves no commit (its last approval withdrawn, its threshold
/// raised past its votes, its branch deleted), so the host does not go on
/// serving one the site no longer does. Every answer is then the 404 of
/// no commit, and `/.well-known/ic-git-site` names none.
#[ic_cdk::update]
fn clear() -> Result<(), String> {
    controller()?;
    clear_now();
    Ok(())
}

pub fn clear_now() {
    let mut s = store::state();
    s.live = None;
    s.next = None;
    s.staged.clear();
    s.error = None;
    store::save(&s);
    store::keep_only(&BTreeSet::new());
    serve::serve_nothing();
}

/// The site's domains, the whole list each time: what the boundary nodes
/// read at `/.well-known/ic-domains`. The git canister proved and checked
/// them; here, only their number and form.
#[ic_cdk::update]
fn set_domains(domains: Vec<String>) -> Result<(), String> {
    controller()?;
    set_domains_now(domains)
}

pub fn set_domains_now(domains: Vec<String>) -> Result<(), String> {
    if domains.len() > ic_git_serve::host::MAX_DOMAINS {
        return Err(format!("a site has at most {} domains", ic_git_serve::host::MAX_DOMAINS));
    }
    if let Some(d) = domains.iter().find(|d| !ic_git_serve::host::domain_form(d)) {
        return Err(format!("{d:?} is not a domain"));
    }
    let old = store::domains();
    store::save_domains(&domains);
    serve::domains_changed(&old);
    Ok(())
}

/// Send this canister's cycles, but what the call keeps back, to `to`: the
/// git canister does before it deletes this one, so they are not lost
/// with it.
#[ic_cdk::update]
async fn drain(to: Principal) -> Result<u128, String> {
    controller()?;
    #[derive(CandidType)]
    struct CanisterIdRecord {
        canister_id: Principal,
    }
    // What the call keeps back: its fee and the cost of running its
    // answer, which the IC reserves until the answer comes. About 41
    // billion, measured on a local replica; a margin over that.
    const MARGIN: u128 = 100_000_000_000;
    let amount = ic_cdk::api::canister_liquid_cycle_balance().saturating_sub(MARGIN);
    if amount == 0 {
        return Ok(0);
    }
    ic_dev_kit_rs::intercanister::call_with_payment::<_, ()>(
        Principal::management_canister(),
        "deposit_cycles",
        (CanisterIdRecord { canister_id: to },),
        amount,
    )
    .await?;
    Ok(amount)
}

#[ic_cdk::query]
fn status() -> Status {
    let mut s = status_now();
    s.cycles = ic_cdk::api::canister_cycle_balance();
    s.installed = INSTALLED.with(|i| i.get());
    #[cfg(target_arch = "wasm32")]
    {
        let heap = core::arch::wasm32::memory_size(0) as u64;
        s.memory = (heap + ic_cdk::stable::stable_size()) * 65_536;
    }
    s
}

pub fn stage_pages(s: Stage) -> Result<u32, String> {
    let mut st = store::state();
    if s.reset {
        st.staged.clear();
    }
    if st.staged.len() + s.pages.len() > store::MAX_PAGES {
        return Err(format!("a site host serves at most {} pages", store::MAX_PAGES));
    }
    st.staged.extend(s.pages);
    store::save(&st);
    Ok(st.staged.len() as u32)
}

pub fn commit_staged(caller: Principal, c: Commit) -> Result<bool, String> {
    let mut s = store::state();
    if s.staged.len() != c.pages as usize {
        return Err(format!("{} pages are staged, not {}; stage them again", s.staged.len(), c.pages));
    }
    if manifest_hash(&s.staged).as_slice() != c.manifest.as_slice() {
        return Err("the pages staged are not the ones named; stage them again".into());
    }
    if c.commit.len() != 40 || !c.commit.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err("a commit is 40 lowercase hex digits".into());
    }
    let rel = store::Release { repo: c.repo, commit: c.commit, pages: std::mem::take(&mut s.staged) };
    let served = match serve::Served::new(rel.clone(), Some(caller)) {
        Ok(served) => served,
        Err(e) => {
            s.error = Some(e.clone());
            store::save(&s);
            return Err(e);
        }
    };
    s.git_canister = Some(caller);
    s.next = Some(rel);
    s.error = None;
    store::save(&s);
    // What neither the commit served nor this one has: blobs of a commit
    // that was being certified, and of a copy left unfinished.
    let keep: BTreeSet<Vec<u8>> = s.live.iter().chain(s.next.iter()).flat_map(|r| r.pages.iter().map(|p| p.oid.to_vec())).collect();
    store::keep_only(&keep);
    Ok(serve::take_next(served))
}

pub fn status_now() -> Status {
    let s = store::state();
    let (blobs, bytes) = store::held();
    Status {
        git_canister: s.git_canister,
        repo: s.live.as_ref().map(|r| r.repo.clone()),
        commit: s.live.as_ref().map(|r| r.commit.clone()),
        pages: s.live.as_ref().map_or(0, |r| r.pages.len() as u32),
        next: s.next.as_ref().map(|r| r.commit.clone()),
        blobs,
        bytes,
        error: s.error,
        cycles: 0,
        memory: 0,
        installed: 0,
    }
}


#[cfg(test)]
mod tests;
