//! Site hosts (docs/LARGE_SITES.md, section 1): a canister for one site,
//! at an origin of its own, which this canister creates, installs, fills
//! and deletes, and is the only controller of.
//!
//! - **The module** is carried here (`MODULE`, from build.rs): one release
//!   of this canister is one release of the site hosts. After its own
//!   upgrade this canister upgrades each site host whose module is not
//!   the one it carries, one at a time, in timer steps (`resume`).
//! - **On** (`turn_on`): create a canister on this canister's subnet with
//!   the cycles the authority sent (the owner's), this canister its only
//!   controller, and install the module. Then the copy.
//! - **The copy** (`sync`), at every change of the site
//!   (`certify::site_changed`) and after an upgrade: the bundle as this
//!   canister serves it (`site::bundle`), the blobs the host lacks sent in
//!   chunks under 2 MiB, the pages staged, and the commit named with the
//!   hash of its pages (ic_git_serve::host). The host serves the commit
//!   once it has certified it whole.
//! - **Domains** (`send_domains`, in each copy): the site's domains, which
//!   the host serves and lists at `/.well-known/ic-domains`, and this
//!   canister then does not (site.rs `hosted`). On and off move them.
//! - **Off** (`turn_off`): the host's cycles sent back to the authority
//!   (to the owner's balance), then the host stopped and deleted.
//!
//! The authority decides who may turn a host on or off and charges the
//! owner (docs/TENANCY.md, "Site hosts"); it tops the hosts up from the
//! owner's balance (`list`).

use crate::store;
use candid::{CandidType, Principal};
use ic_git_serve::host::{manifest_hash, Commit, Page, Put, Stage};
use ic_git_serve::{chunk_count, chunk_span};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

/// The site host module, gzipped: what `turn_on` installs and `resume`
/// upgrades to. Empty in a build without it (build.rs).
pub static MODULE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/site_host.wasm.gz"));

/// The SHA-256 of `MODULE`, hex: the module hash the IC reports for every
/// site host this build installed, and what `ic-git#site-host` names.
/// `None` in a build without one.
pub fn module_hash() -> Option<String> {
    use sha2::{Digest, Sha256};
    thread_local! {
        static HASH: RefCell<Option<Option<String>>> = const { RefCell::new(None) };
    }
    HASH.with(|h| h.borrow_mut().get_or_insert_with(|| (!MODULE.is_empty()).then(|| hex::encode(Sha256::digest(MODULE)))).clone())
}

/// The most pages a site host is sent: as many as one walk of a bundle
/// lists (site.rs `BUNDLE_DIRS` bounds the walk too).
pub const MAX_PAGES: usize = 100_000;

/// How many blob ids one `missing` asks about, and how many bytes of
/// pages one `stage` carries: each under the 2 MiB a message may.
const ASK: usize = 10_000;
const STAGE_BYTES: usize = 1_000_000;

/// A repo's site host, as this canister keeps it (`sitehost:<repo>`).
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SiteHost {
    pub canister: Principal,
    /// The SHA-256 (hex) of the module installed there; empty until the
    /// install has been made.
    pub module: String,
    /// The commit last copied there, and the hash of its pages.
    pub commit: Option<String>,
    pub manifest: Option<String>,
    /// Why the last copy or install failed, if it did.
    pub error: Option<String>,
    /// What the last copy sent: blobs, bytes, and the instructions this
    /// canister spent on it.
    pub sent_blobs: u64,
    pub sent_bytes: u64,
    pub instructions: u64,
    /// The domains last sent to the host and taken (`send_domains`);
    /// `None` until a list has been, as on a record made before them.
    #[serde(default)]
    pub domains: Option<Vec<String>>,
}

const PREFIX: &str = "sitehost:";

pub fn get(repo: &str) -> Option<SiteHost> {
    crate::kv::get_json(&format!("{PREFIX}{repo}"))
}

fn save(repo: &str, h: &SiteHost) {
    crate::kv::set_json(&format!("{PREFIX}{repo}"), h);
}

fn forget(repo: &str) {
    crate::kv::remove(&format!("{PREFIX}{repo}"));
}

/// Every site host, by repo: what the authority tops up.
pub fn list() -> Vec<(String, SiteHost)> {
    crate::kv::keys_with_prefix(PREFIX)
        .into_iter()
        .filter_map(|k| crate::kv::get_json(&k).map(|h| (k[PREFIX.len()..].to_string(), h)))
        .collect()
}

/// A future of a call to a site host: `Err` when the call failed, and
/// otherwise its answer.
pub type Fut<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + 'a>>;

/// A site host's methods, as `sync` calls them (canisters/site): over
/// messages (`Remote`), or, in tests, the module itself.
pub trait Host {
    fn missing<'a>(&'a self, blobs: Vec<(ByteBuf, u64)>) -> Fut<'a, Vec<ByteBuf>>;
    fn put<'a>(&'a self, p: Put) -> Fut<'a, Result<bool, String>>;
    fn stage<'a>(&'a self, s: Stage) -> Fut<'a, Result<u32, String>>;
    fn commit<'a>(&'a self, c: Commit) -> Fut<'a, Result<bool, String>>;
    fn clear<'a>(&'a self) -> Fut<'a, Result<(), String>>;
    fn set_domains<'a>(&'a self, domains: Vec<String>) -> Fut<'a, Result<(), String>>;
}

/// A site host over messages.
pub struct Remote(pub Principal);

impl Host for Remote {
    fn missing<'a>(&'a self, blobs: Vec<(ByteBuf, u64)>) -> Fut<'a, Vec<ByteBuf>> {
        Box::pin(ic_dev_kit_rs::intercanister::call(self.0, "missing", (blobs,)))
    }
    fn put<'a>(&'a self, p: Put) -> Fut<'a, Result<bool, String>> {
        Box::pin(ic_dev_kit_rs::intercanister::call(self.0, "put", (p,)))
    }
    fn stage<'a>(&'a self, s: Stage) -> Fut<'a, Result<u32, String>> {
        Box::pin(ic_dev_kit_rs::intercanister::call(self.0, "stage", (s,)))
    }
    fn commit<'a>(&'a self, c: Commit) -> Fut<'a, Result<bool, String>> {
        Box::pin(ic_dev_kit_rs::intercanister::call(self.0, "commit", (c,)))
    }
    fn clear<'a>(&'a self) -> Fut<'a, Result<(), String>> {
        Box::pin(ic_dev_kit_rs::intercanister::call(self.0, "clear", ()))
    }
    fn set_domains<'a>(&'a self, domains: Vec<String>) -> Fut<'a, Result<(), String>> {
        Box::pin(ic_dev_kit_rs::intercanister::call(self.0, "set_domains", (domains,)))
    }
}

thread_local! {
    /// The repos whose host a call is creating, copying to or deleting.
    /// Heap: an upgrade ends every call.
    static BUSY: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
    /// The repos whose host is due a copy, and whether a worker runs.
    static DUE: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
    static WORKING: Cell<bool> = const { Cell::new(false) };
}

/// A repo's turn at its site host, given back when dropped.
struct Turn(String);

impl Turn {
    fn take(repo: &str) -> Result<Turn, String> {
        if BUSY.with(|b| b.borrow_mut().insert(repo.to_string())) {
            Ok(Turn(repo.to_string()))
        } else {
            Err(format!("{repo}'s site host is busy; try again once the call before ends"))
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        BUSY.with(|b| b.borrow_mut().remove(&self.0));
    }
}

/// The copy the site's change calls for, if it has a host.
pub fn changed(repo: &str) {
    if get(repo).is_none() {
        return;
    }
    DUE.with(|d| d.borrow_mut().insert(repo.to_string()));
    arm();
}

/// After this canister's install or upgrade: every host is upgraded to
/// the module carried here, if it runs another, and copied to again
/// (a copy cut off by the upgrade goes on; one that is current sends
/// nothing).
pub fn resume() {
    for (repo, _) in list() {
        DUE.with(|d| d.borrow_mut().insert(repo));
    }
    arm();
}

#[cfg(target_arch = "wasm32")]
fn arm() {
    if WORKING.with(|w| w.replace(true)) {
        return;
    }
    ic_cdk_timers::set_timer(std::time::Duration::ZERO, work());
}

#[cfg(not(target_arch = "wasm32"))]
fn arm() {}

/// The worker: each host due, one at a time, upgraded first if it runs
/// another module than the one carried here, then copied to. A failure
/// is on the host's record, and a call that did not go through is tried
/// again a minute later.
#[cfg(target_arch = "wasm32")]
async fn work() {
    struct Working;
    impl Drop for Working {
        fn drop(&mut self) {
            WORKING.with(|w| w.set(false));
        }
    }
    let _working = Working;
    while let Some(repo) = DUE.with(|d| d.borrow_mut().pop_first()) {
        let Some(h) = get(&repo) else { continue };
        let result = match upgrade(&repo, &h).await {
            Ok(()) => sync(&repo, &Remote(h.canister)).await,
            Err(e) => Err(Failed::Call(e)),
        };
        if let Err(Failed::Call(_)) = result {
            ic_cdk_timers::set_timer(std::time::Duration::from_secs(60), async move { changed(&repo) });
        }
    }
}

/// Why a copy stopped: a call that did not go through (tried again), or
/// an answer that refused it (on record until the site changes).
#[derive(Debug, PartialEq, Eq)]
pub enum Failed {
    Call(String),
    Refused(String),
}

/// The management canister's arguments, as far as these calls use them.
#[derive(CandidType)]
struct CreateArgs {
    settings: Option<Settings>,
}

#[derive(CandidType)]
struct Settings {
    controllers: Option<Vec<Principal>>,
}

#[derive(CandidType, Deserialize)]
struct Created {
    canister_id: Principal,
}

#[derive(CandidType, Serialize)]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
enum Mode {
    #[serde(rename = "install")]
    Install,
    #[serde(rename = "upgrade")]
    Upgrade(Option<UpgradeArgs>),
}

#[derive(CandidType, Serialize)]
struct UpgradeArgs {
    skip_pre_upgrade: Option<bool>,
}

#[derive(CandidType)]
struct InstallArgs {
    mode: Mode,
    canister_id: Principal,
    wasm_module: ByteBuf,
    arg: ByteBuf,
}

#[derive(CandidType)]
struct Id {
    canister_id: Principal,
}

#[derive(CandidType, Deserialize)]
struct StatusReply {
    cycles: candid::Nat,
}

/// What a site host holds, as the IC's `canister_status` tells this
/// canister, its controller: it answers for a host that is frozen, which
/// runs no call of its own. None if the read failed.
pub async fn cycles_of(canister: Principal) -> Option<u128> {
    let status: Result<StatusReply, String> = ic_dev_kit_rs::intercanister::call(management(), "canister_status", (Id { canister_id: canister },)).await;
    status.ok().map(|s| u128::try_from(s.cycles.0).unwrap_or(u128::MAX))
}

fn management() -> Principal {
    Principal::management_canister()
}

async fn install(canister: Principal, mode: Mode) -> Result<(), String> {
    let arg = candid::encode_args(()).map_err(|e| e.to_string())?;
    ic_dev_kit_rs::intercanister::call::<_, ()>(
        management(),
        "install_code",
        (InstallArgs { mode, canister_id: canister, wasm_module: ByteBuf::from(MODULE.to_vec()), arg: ByteBuf::from(arg) },),
    )
    .await
    .map_err(|e| format!("install_code: {e}"))
}

/// The host's module, if it is not the one carried here: installed (a
/// host whose install failed at its creation) or upgraded.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
async fn upgrade(repo: &str, h: &SiteHost) -> Result<(), String> {
    let Some(hash) = module_hash() else { return Ok(()) };
    if h.module == hash {
        return Ok(());
    }
    let _turn = Turn::take(repo)?;
    let mode = if h.module.is_empty() { Mode::Install } else { Mode::Upgrade(Some(UpgradeArgs { skip_pre_upgrade: None })) };
    let result = install(h.canister, mode).await;
    let mut now = get(repo).ok_or("the host is gone")?;
    match result {
        Ok(()) => {
            now.module = hash;
            now.error = None;
        }
        Err(ref e) => now.error = Some(e.clone()),
    }
    save(repo, &now);
    result
}

/// Create the repo's site host with `cycles`, this canister its only
/// controller, and install the module; the copy follows on a timer. A
/// repo with a host already has it named again. The canister is on record
/// from its creation, so an install that fails is made again (`resume`)
/// rather than the canister lost.
pub async fn turn_on(repo: &str, cycles: u64) -> Result<Principal, String> {
    let Some(_) = module_hash() else {
        return Err("this build of the git canister carries no site host module".into());
    };
    if crate::site::get_config(repo).is_none() {
        return Err(format!("no site configured for {repo}: set_site first"));
    }
    if let Some(h) = get(repo) {
        return Ok(h.canister);
    }
    let _turn = Turn::take(repo)?;
    // Over messages the cycles came with the call, and are taken now,
    // before the first await; in one canister none came, and the
    // creation is paid from its own.
    let authority = crate::peer::AUTHORITY.get();
    if authority.is_some() && accept(cycles) < cycles {
        return Err(format!("a site host is created with {cycles} cycles, sent with the call"));
    }
    let me = ic_cdk::api::canister_self();
    let created: Result<Created, String> = ic_dev_kit_rs::intercanister::call_with_payment(
        management(),
        "create_canister",
        (CreateArgs { settings: Some(Settings { controllers: Some(vec![me]) }) },),
        cycles as u128,
    )
    .await;
    let created = match created {
        Ok(c) => c,
        Err(e) => {
            // The IC refused the creation and its cycles came back here:
            // they go back to the authority, which refunds the owner.
            if let Some(a) = authority {
                let back: Result<(), String> =
                    ic_dev_kit_rs::intercanister::call_with_payment(management(), "deposit_cycles", (Id { canister_id: a },), cycles as u128).await;
                if let Err(b) = back {
                    ic_cdk::println!("site host for {repo}: {cycles} cycles kept here, not sent back ({b})");
                }
            }
            return Err(format!("create_canister: {e}"));
        }
    };
    let id = created.canister_id;
    let mut h = SiteHost { canister: id, module: String::new(), commit: None, manifest: None, error: None, sent_blobs: 0, sent_bytes: 0, instructions: 0, domains: None };
    save(repo, &h);
    match install(id, Mode::Install).await {
        Ok(()) => h.module = module_hash().unwrap_or_default(),
        Err(e) => h.error = Some(e),
    }
    save(repo, &h);
    drop(_turn);
    hosting_changed(repo);
    Ok(id)
}

fn accept(cycles: u64) -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        u64::try_from(ic_cdk::api::msg_cycles_accept(cycles as u128)).unwrap_or(0)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        cycles
    }
}

/// Send the host's cycles to `to` (the authority, which credits the
/// owner), then stop and delete it. `Ok` with what was sent back; a repo
/// with no host is `Ok(0)`. A host too short of cycles to send any back
/// is deleted all the same.
pub async fn turn_off(repo: &str, to: Principal) -> Result<u64, String> {
    let Some(h) = get(repo) else { return Ok(0) };
    let _turn = Turn::take(repo)?;
    let drained: Result<Result<u128, String>, String> = ic_dev_kit_rs::intercanister::call(h.canister, "drain", (to,)).await;
    let returned = match drained {
        Ok(Ok(n)) => n,
        other => {
            // Frozen, or with no module: what it holds is the freezing
            // reserve at most, which no call can move.
            let status: Result<StatusReply, String> = ic_dev_kit_rs::intercanister::call(management(), "canister_status", (Id { canister_id: h.canister },)).await;
            let cycles = status.map(|s| u128::try_from(s.cycles.0).unwrap_or(u128::MAX)).unwrap_or(u128::MAX);
            if cycles > 10_000_000_000 {
                return Err(format!("the site host's cycles could not be sent back ({other:?}); nothing was deleted, try again"));
            }
            0
        }
    };
    ic_dev_kit_rs::intercanister::call::<_, ()>(management(), "stop_canister", (Id { canister_id: h.canister },))
        .await
        .map_err(|e| format!("stop_canister: {e}"))?;
    ic_dev_kit_rs::intercanister::call::<_, ()>(management(), "delete_canister", (Id { canister_id: h.canister },))
        .await
        .map_err(|e| format!("delete_canister: {e}"))?;
    forget(repo);
    hosting_changed(repo);
    Ok(u64::try_from(returned).unwrap_or(u64::MAX))
}

/// The pages of the site as this canister serves it, for its host, and
/// the commit they are; `None` when the site serves nothing. A file at a
/// URL the host answers itself (`/.well-known/ic-git-site`,
/// `/.well-known/ic-domains`: `ic_git_serve::host::reserved`) is no page
/// of the site there and is not sent, nor its blob: the manifest the host
/// is given is of the pages left, and the host leaves such a page out on
/// its side too, whatever it is sent.
pub fn pages(repo: &str) -> Result<Option<(String, Vec<Page>)>, String> {
    let bundle = crate::site::bundle(repo, MAX_PAGES).map_err(|()| format!("{repo}'s site is past what one walk of its bundle reads"))?;
    let Some(commit) = bundle.commit() else { return Ok(None) };
    let pages = bundle
        .pages
        .iter()
        .filter(|p| !ic_git_serve::host::reserved(&p.sub))
        .filter_map(|p| {
            let o = store::get_object_stored(p.oid()).filter(|o| o.object_type == store::ObjectType::Blob)?;
            Some(Page { url: p.sub.clone(), path: p.path().to_string(), oid: ByteBuf::from(p.oid().as_slice().to_vec()), size: u64::from(o.size) })
        })
        .collect();
    Ok(Some((store::oid_hex(&commit), pages)))
}

/// The manifest a host is on record with once cleared: the hash of no
/// pages. `None` is a host whose state is not known (a copy under way, or
/// one whose answer was lost), which is cleared again.
fn cleared() -> String {
    hex::encode(manifest_hash(&[]))
}

/// Copy the site to its host: what it lacks, then the pages and the
/// commit. Nothing is sent when the host has this commit's pages already.
/// A site that serves no commit (its last approval withdrawn, its
/// threshold raised past its votes, its branch deleted: what `/site/`
/// then answers is no page of it) has its host cleared, so the host does
/// not go on serving a commit the site no longer does.
pub async fn sync<H: Host>(repo: &str, host: &H) -> Result<(), Failed> {
    let _turn = Turn::take(repo).map_err(Failed::Call)?;
    send_domains(repo, host).await?;
    copy(repo, host).await
}

/// The site's domains, to its host, if they are not the ones it took
/// last: the host serves the site at them and lists them at
/// `/.well-known/ic-domains`, which the boundary nodes read. Sent before
/// the copy, so a commit the host refuses does not keep the list from it.
async fn send_domains<H: Host>(repo: &str, host: &H) -> Result<(), Failed> {
    let Some(h) = get(repo) else { return Ok(()) };
    let want = crate::site::get_config(repo).map(|c| c.domains).unwrap_or_default();
    if h.domains.as_ref() == Some(&want) {
        return Ok(());
    }
    let taken = host.set_domains(want.clone()).await.map_err(Failed::Call)?;
    let mut now = get(repo).ok_or_else(|| Failed::Call("the host is gone".into()))?;
    match taken {
        Ok(()) => {
            now.domains = Some(want);
            save(repo, &now);
            Ok(())
        }
        Err(e) => {
            now.error = Some(e.clone());
            save(repo, &now);
            Err(Failed::Refused(e))
        }
    }
}

/// The copy itself, its turn taken (`sync`).
async fn copy<H: Host>(repo: &str, host: &H) -> Result<(), Failed> {
    let refused = |e: String| {
        if let Some(mut h) = get(repo) {
            h.error = Some(e.clone());
            save(repo, &h);
        }
        Failed::Refused(e)
    };
    let call = |e: String| Failed::Call(e);
    let (commit, pages) = match pages(repo) {
        Ok(Some(p)) => p,
        Ok(None) => {
            let Some(h) = get(repo) else { return Ok(()) };
            if h.commit.is_none() && h.manifest.as_deref() == Some(cleared().as_str()) && h.error.is_none() {
                return Ok(());
            }
            host.clear().await.map_err(call)?.map_err(&refused)?;
            if let Some(mut h) = get(repo) {
                h.commit = None;
                h.manifest = Some(cleared());
                h.error = None;
                (h.sent_blobs, h.sent_bytes, h.instructions) = (0, 0, 0);
                save(repo, &h);
            }
            return Ok(());
        }
        Err(e) => return Err(refused(e)),
    };
    let manifest = manifest_hash(&pages);
    let Some(mut h) = get(repo) else { return Ok(()) };
    if h.commit.as_deref() == Some(commit.as_str()) && h.manifest.as_deref() == Some(hex::encode(manifest).as_str()) && h.error.is_none() {
        return Ok(());
    }
    // Until this copy ends the host's state is not known: one that
    // stops part way, or whose answer is lost, is not taken for cleared.
    if h.manifest.is_some() {
        h.manifest = None;
        save(repo, &h);
    }
    let start = instructions();
    // 1. What it lacks.
    let mut blobs: Vec<(ByteBuf, u64)> = Vec::new();
    let mut seen = BTreeSet::new();
    for p in &pages {
        if seen.insert(p.oid.clone()) {
            blobs.push((p.oid.clone(), p.size));
        }
    }
    let mut lacking = Vec::new();
    for ask in blobs.chunks(ASK) {
        lacking.extend(host.missing(ask.to_vec()).await.map_err(call)?);
    }
    // 2. Each blob it lacks, a chunk a call, inflated once.
    let (mut sent_blobs, mut sent_bytes) = (0u64, 0u64);
    for oid in &lacking {
        let id = (oid.len() == 20).then(|| store::Oid::try_from(oid.as_slice()).ok()).flatten();
        let Some(o) = id.and_then(|id| store::get_object_stored(&id)) else {
            return Err(refused(format!("blob {} is not in this canister's store", hex::encode(oid))));
        };
        let body = o.content();
        for i in 0..chunk_count(body.len()) {
            let bytes = ByteBuf::from(body[chunk_span(body.len(), i)].to_vec());
            let put = Put { oid: oid.clone(), size: body.len() as u64, chunk: i as u32, bytes };
            host.put(put).await.map_err(call)?.map_err(&refused)?;
        }
        sent_blobs += 1;
        sent_bytes += body.len() as u64;
    }
    // 3. The pages, in batches.
    let mut batch: Vec<Page> = Vec::new();
    let mut bytes = 0;
    let mut first = true;
    for p in pages.iter().cloned() {
        let size = p.url.len() + p.path.len() + 64;
        if !batch.is_empty() && bytes + size > STAGE_BYTES {
            host.stage(Stage { reset: first, pages: std::mem::take(&mut batch) }).await.map_err(call)?.map_err(&refused)?;
            first = false;
            bytes = 0;
        }
        bytes += size;
        batch.push(p);
    }
    host.stage(Stage { reset: first, pages: batch }).await.map_err(call)?.map_err(&refused)?;
    // 4. The commit.
    let c = Commit { repo: repo.to_string(), commit: commit.clone(), pages: pages.len() as u32, manifest: ByteBuf::from(manifest.to_vec()) };
    host.commit(c).await.map_err(call)?.map_err(&refused)?;
    if let Some(mut h) = get(repo) {
        h.commit = Some(commit);
        h.manifest = Some(hex::encode(manifest));
        h.error = None;
        h.sent_blobs = sent_blobs;
        h.sent_bytes = sent_bytes;
        h.instructions = instructions().saturating_sub(start);
        save(repo, &h);
    }
    Ok(())
}

/// The instructions this call context has spent, across its awaits.
fn instructions() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        ic_cdk::api::call_context_instruction_counter()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0
    }
}

/// The site's host came or went: its domains are the host's to serve
/// from now, or this canister's again (site.rs `hosted`). This canister's
/// domains file and its entries at them are made anew, and a host is
/// sent the list with the copy (`site_changed`).
pub(crate) fn hosting_changed(repo: &str) {
    crate::certify::domains_changed();
    crate::certify::site_changed(repo);
}

/// Take a host off record, for tests.
#[cfg(test)]
pub(crate) fn forget_for_tests(repo: &str) {
    forget(repo);
}

/// Put a host on record, for tests of the copy.
#[cfg(test)]
pub(crate) fn record_for_tests(repo: &str, canister: Principal) {
    save(repo, &SiteHost { canister, module: String::new(), commit: None, manifest: None, error: None, sent_blobs: 0, sent_bytes: 0, instructions: 0, domains: None });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ObjectType;
    use futures::executor::block_on;
    use std::cell::RefCell;

    /// The site host module itself, called in this thread: what it was
    /// asked, by method.
    #[derive(Default)]
    struct Local {
        asked: RefCell<Vec<&'static str>>,
    }

    impl Host for Local {
        fn missing<'a>(&'a self, blobs: Vec<(ByteBuf, u64)>) -> Fut<'a, Vec<ByteBuf>> {
            self.asked.borrow_mut().push("missing");
            Box::pin(async move { Ok(site_canister::missing_of(blobs)) })
        }
        fn put<'a>(&'a self, p: Put) -> Fut<'a, Result<bool, String>> {
            self.asked.borrow_mut().push("put");
            Box::pin(async move { Ok(site_canister::store::put(p)) })
        }
        fn stage<'a>(&'a self, s: Stage) -> Fut<'a, Result<u32, String>> {
            self.asked.borrow_mut().push("stage");
            Box::pin(async move { Ok(site_canister::stage_pages(s)) })
        }
        fn commit<'a>(&'a self, c: Commit) -> Fut<'a, Result<bool, String>> {
            self.asked.borrow_mut().push("commit");
            Box::pin(async move { Ok(site_canister::commit_staged(Principal::anonymous(), c)) })
        }
        fn clear<'a>(&'a self) -> Fut<'a, Result<(), String>> {
            self.asked.borrow_mut().push("clear");
            Box::pin(async move {
                site_canister::clear_now();
                Ok(Ok(()))
            })
        }
        fn set_domains<'a>(&'a self, domains: Vec<String>) -> Fut<'a, Result<(), String>> {
            self.asked.borrow_mut().push("set_domains");
            Box::pin(async move { Ok(site_canister::set_domains_now(domains)) })
        }
    }

    fn tree(entries: &[(&str, &str, &store::Oid)]) -> store::Oid {
        let mut t = Vec::new();
        for (mode, name, oid) in entries {
            t.extend_from_slice(format!("{mode} {name}\0").as_bytes());
            t.extend_from_slice(oid.as_slice());
        }
        store::put_object(ObjectType::Tree, &t)
    }

    fn commit(repo: &str, root: &store::Oid) -> store::Oid {
        let c = format!("tree {}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\nmsg\n", store::oid_hex(root));
        let oid = store::put_object(ObjectType::Commit, c.as_bytes());
        let branch = store::head_target(repo).unwrap();
        store::set_ref(repo, &branch, oid).unwrap();
        oid
    }

    /// dist/ is the site: index.html, a script past one answer, a
    /// directory with an index, and its headers.
    fn site(repo: &str, script: &[u8]) -> store::Oid {
        let blob = |b: &[u8]| store::put_object(ObjectType::Blob, b);
        let (index, js, doc, hdrs) = (blob(b"<h1>hi</h1>"), blob(script), blob(b"<p>docs</p>"), blob(b"/*\n  X-Frame-Options: DENY\n"));
        let docs = tree(&[("100644", "index.html", &doc)]);
        let dist = tree(&[("100644", "_headers", &hdrs), ("100644", "app.js", &js), ("40000", "docs", &docs), ("100644", "index.html", &index)]);
        let readme = blob(b"not served");
        commit(repo, &tree(&[("100644", "README", &readme), ("40000", "dist", &dist)]))
    }

    #[test]
    fn a_site_is_copied_and_then_only_what_changed() {
        store::create_repo("web").unwrap();
        crate::mirror::ungated_for_tests("web");
        crate::site::set_config("web", "dist".into()).unwrap();
        let script: Vec<u8> = (0..ic_git_serve::CHUNK + 5).map(|i| (i % 253) as u8).collect();
        let first = site("web", &script);
        record_for_tests("web", Principal::anonymous());
        let host = Local::default();
        block_on(sync("web", &host)).unwrap();

        let h = get("web").unwrap();
        assert_eq!(h.commit, Some(store::oid_hex(&first)));
        assert_eq!((h.sent_blobs, h.error), (4, None), "index, script, docs and _headers");
        let puts = host.asked.borrow().iter().filter(|m| **m == "put").count();
        assert_eq!(puts, 5, "the script in two chunks");
        let get = |url: &str| site_canister::serve::http_request(url, "GET", None);
        let home = get("/");
        assert_eq!(home.body, b"<h1>hi</h1>");
        assert!(home.headers.contains(&("X-Ic-Git-Path".to_string(), "dist/index.html".to_string())));
        assert!(home.headers.contains(&("X-Frame-Options".to_string(), "DENY".to_string())));
        assert_eq!(get("/docs/").body, b"<p>docs</p>");
        assert_eq!(get("/app.js").body, script[..ic_git_serve::CHUNK]);
        assert_eq!(get("/README").status_code, 404, "only the site's root is copied");

        // The same commit again: one look, nothing sent.
        host.asked.borrow_mut().clear();
        block_on(sync("web", &host)).unwrap();
        assert!(host.asked.borrow().is_empty(), "{:?}", host.asked.borrow());

        // A change of one file sends that file.
        let mut changed = script.clone();
        changed[0] ^= 1;
        let second = site("web", &changed);
        block_on(sync("web", &host)).unwrap();
        let h = get_host("web");
        assert_eq!((h.commit, h.sent_blobs, h.sent_bytes), (Some(store::oid_hex(&second)), 1, changed.len() as u64));
        assert_eq!(get("/app.js").body[0], changed[0]);
        assert_eq!(site_canister::status_now().blobs, 4, "the script before is dropped");
    }

    /// On a governed repo the host serves what `/site/` does: the approved
    /// commit, and nothing once no commit is approved. A withdrawn approval
    /// (or a threshold raised past the votes, or the branch deleted) clears
    /// the host rather than leaving the commit served there; asked again,
    /// nothing is sent; approved again, it is copied again.
    #[test]
    fn a_host_serves_nothing_once_the_site_serves_no_commit() {
        store::create_repo("gov").unwrap();
        crate::site::set_config("gov", "dist".into()).unwrap();
        let c1 = site("gov", b"app");
        let approve = |seq: u64, c: Option<&store::Oid>| {
            let keys = c.map(|c| crate::mirror::commit_key(c.as_slice())).into_iter().collect();
            assert!(crate::mirror::set_approved("gov", seq, Some(keys)));
            crate::site::advance("gov");
        };
        approve(1, Some(&c1));
        record_for_tests("gov", Principal::anonymous());
        let host = Local::default();
        block_on(sync("gov", &host)).unwrap();
        let get = |url: &str| site_canister::serve::http_request(url, "GET", None);
        assert_eq!(get("/").body, b"<h1>hi</h1>");
        assert_eq!(site_canister::status_now().commit, Some(store::oid_hex(&c1)));

        // The approval withdrawn: /site/ serves no commit, nor does the host.
        approve(2, None);
        assert_eq!(crate::site::serve("gov", "").status_code, 404);
        block_on(sync("gov", &host)).unwrap();
        assert_eq!(host.asked.borrow().last(), Some(&"clear"));
        let s = site_canister::status_now();
        assert_eq!((s.commit, s.next, s.blobs), (None, None, 0));
        for url in ["/", "/app.js", "/docs/", "/.well-known/ic-git-site"] {
            let res = get(url);
            assert_eq!(res.status_code, 404, "{url}");
            assert_eq!(res.body, b"this site host serves no commit\n", "{url}");
        }
        let h = get_host("gov");
        assert_eq!((h.commit, h.error), (None, None));

        // Asked again: nothing is sent.
        host.asked.borrow_mut().clear();
        block_on(sync("gov", &host)).unwrap();
        assert!(host.asked.borrow().is_empty(), "{:?}", host.asked.borrow());

        // Approved again: copied again, whole.
        approve(3, Some(&c1));
        block_on(sync("gov", &host)).unwrap();
        assert_eq!(get("/").body, b"<h1>hi</h1>");
        assert_eq!(get_host("gov").sent_blobs, 4);
    }

    fn get_host(repo: &str) -> SiteHost {
        super::get(repo).unwrap()
    }

    #[test]
    fn a_refusal_is_on_record() {
        store::create_repo("bad").unwrap();
        crate::mirror::ungated_for_tests("bad");
        crate::site::set_config("bad", String::new()).unwrap();
        let hdrs = store::put_object(ObjectType::Blob, b"/*\n  Content-Type: text/plain\n");
        let index = store::put_object(ObjectType::Blob, b"i");
        commit("bad", &tree(&[("100644", "_headers", &hdrs), ("100644", "index.html", &index)]));
        record_for_tests("bad", Principal::anonymous());
        let e = block_on(sync("bad", &Local::default())).unwrap_err();
        assert!(matches!(&e, Failed::Refused(m) if m.contains("not a header a site sets")), "{e:?}");
        assert!(get_host("bad").error.unwrap().contains("not a header"));
        // A repo with no host is not copied anywhere.
        crate::site::set_config("bad", String::new()).unwrap();
        assert_eq!(block_on(sync("nohost", &Local::default())), Ok(()));
    }

    /// The site's domains go to its host with the copy, once: again only
    /// when the list changes, and before the commit, so a commit the host
    /// refuses does not keep them from it.
    #[test]
    fn its_domains_go_to_the_host() {
        store::create_repo("dom").unwrap();
        crate::mirror::ungated_for_tests("dom");
        crate::site::set_config("dom", "dist".into()).unwrap();
        site("dom", b"app");
        record_for_tests("dom", Principal::anonymous());
        crate::site::set_domains("dom", vec!["app.example".into()], vec!["app.example".into()]).unwrap();
        let host = Local::default();
        block_on(sync("dom", &host)).unwrap();
        assert_eq!(host.asked.borrow().first(), Some(&"set_domains"));
        assert_eq!(get_host("dom").domains, Some(vec!["app.example".to_string()]));
        let file = site_canister::serve::http_request("/.well-known/ic-domains", "GET", None);
        assert_eq!(file.body, b"app.example\n");

        host.asked.borrow_mut().clear();
        block_on(sync("dom", &host)).unwrap();
        assert!(host.asked.borrow().is_empty(), "{:?}", host.asked.borrow());

        crate::site::set_domains("dom", vec!["app.example".into(), "www.app.example".into()], vec!["www.app.example".into()]).unwrap();
        block_on(sync("dom", &host)).unwrap();
        assert_eq!(*host.asked.borrow(), ["set_domains"], "the list, and no copy");
        let file = site_canister::serve::http_request("/.well-known/ic-domains", "GET", None);
        assert_eq!(file.body, b"app.example\nwww.app.example\n");
    }
}
