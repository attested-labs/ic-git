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
//! - **The copy** (`sync`, in steps: `step`), at every change of the site
//!   (`certify::site_changed`) and after an upgrade: the bundle as this
//!   canister serves it (`site::bundle`), the blobs the host lacks sent in
//!   chunks under 2 MiB, the pages staged, and the commit named with the
//!   hash of its pages (ic_git_serve::host). The host serves the commit
//!   once it has certified it whole.
//! - **Who pays for a copy**: the repo's owner, for every byte sent (the
//!   blobs the host lacks, the pages staged), charged by the authority
//!   before the bytes go (`pay`, `AuthoritySide::charge_copy`) at the
//!   price of a byte pushed. Whatever started the copy: a push, an
//!   approval, a new root, the host turned on (the whole site), a copy
//!   tried again (what has not arrived: the host keeps the blobs it was
//!   sent, and bytes charged and not yet sent are counted, `Meter`), this
//!   canister's upgrade (nothing, for a host that is current). An owner
//!   who does not pay is sent nothing, and the host's record says why. A
//!   repo's copies are counted too, `COPIES_PER_DAY` at most.
//! - **The worker** (`turn`) gives each repo due one step at a time, in
//!   turn, so a large copy does not hold up another site's. A copy that
//!   failed is tried again after a minute, then two, doubling up to an
//!   hour (`backoff`); a host the IC shows with no module is installed
//!   again.
//! - **Domains** (`send_domains`, at each step of a copy): the site's domains, which
//!   the host serves and lists at `/.well-known/ic-domains`, and this
//!   canister then does not (site.rs `hosted`). On and off move them.
//! - **Off** (`turn_off`): the host's cycles drained to this canister and
//!   kept owed to the repo (`owed`) until the authority has taken them
//!   (`settle`, `AuthoritySide::site_host_returned`), which credits the
//!   owner by what arrives; then the host stopped and deleted.
//!
//! The authority decides who may turn a host on or off and charges the
//! owner (docs/TENANCY.md, "Site hosts"); it tops up the hosts it has on
//! record from the owners' balances, and asks this canister only what
//! they hold (`read`).

use crate::store;
use candid::{CandidType, Principal};
use ic_git_serve::host::{manifest_hash, Commit, Page, Put, Stage};
use ic_git_serve::{chunk_count, chunk_span};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
    set_unsure(repo, false);
}

/// `sitehost-unsure:<repo>`: the answer to a copy's last call, the one
/// that names the commit the host serves, was lost (`finish`), so it
/// serves that commit or the one on its record, and which is not known
/// until a copy ends or it is cleared.
const UNSURE: &str = "sitehost-unsure:";

fn unsure(repo: &str) -> bool {
    crate::kv::get_bytes(&format!("{UNSURE}{repo}")).is_some()
}

fn set_unsure(repo: &str, unsure: bool) {
    let key = format!("{UNSURE}{repo}");
    match unsure {
        true => crate::kv::set_bytes(&key, Vec::new()),
        false => crate::kv::remove(&key),
    }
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
    /// The repos whose host is due a step of a copy, in the order they
    /// get one, and whether a worker runs.
    static DUE: RefCell<VecDeque<String>> = const { RefCell::new(VecDeque::new()) };
    static WORKING: Cell<bool> = const { Cell::new(false) };
    /// The copies under way: what each host still lacks (`Plan`).
    static PLANS: RefCell<BTreeMap<String, Plan>> = const { RefCell::new(BTreeMap::new()) };
    /// How many times in a row each repo's copy has failed, and the repos
    /// a timer will try again.
    static TRIES: RefCell<BTreeMap<String, u32>> = const { RefCell::new(BTreeMap::new()) };
    static WAITING: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
}

/// A repo's turn at its site host, given back when dropped.
fn host_turn(repo: &str) -> Result<crate::turn::Keyed, String> {
    crate::turn::Keyed::take(&BUSY, repo).ok_or_else(|| format!("{repo}'s site host is busy; try again once the call before ends"))
}

fn enqueue(repo: &str) {
    DUE.with(|d| {
        let mut d = d.borrow_mut();
        if !d.iter().any(|r| r == repo) {
            d.push_back(repo.to_string());
        }
    });
}

/// The copy the site's change calls for, if it has a host: now, however
/// its last copy went.
pub fn changed(repo: &str) {
    if get(repo).is_none() {
        return;
    }
    TRIES.with(|t| t.borrow_mut().remove(repo));
    enqueue(repo);
    arm();
}

/// After this canister's install or upgrade: every host is upgraded to
/// the module carried here, if it runs another, and copied to again
/// (a copy cut off by the upgrade goes on; one that is current sends
/// nothing), and what hosts returned and the authority has not taken is
/// offered it again (`settle`).
pub fn resume() {
    for (repo, _) in list() {
        enqueue(&repo);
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

/// How long after its `tries`-th failure in a row a copy is tried again,
/// in seconds: a minute, doubling, an hour at most. Until 2026-12-22 it
/// was a minute every time, for good: a host that was frozen, or whose
/// owner had stopped paying, was called every minute at this canister's
/// cost.
pub fn backoff(tries: u32) -> u64 {
    (60u64 << tries.saturating_sub(1).min(6)).min(3600)
}

/// One turn of the worker: the repo at the front of the queue takes one
/// step of its copy (`step`), and, not done, goes to the back, behind
/// every other repo due. So each site waits one step of each other, not
/// a whole copy: until 2026-12-22 the worker finished one site before it
/// began the next, and a tenant who kept a large copy going held up every
/// other host's. `None` when no repo is due.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
pub(crate) async fn turn<H: Host>(host_of: impl Fn(Principal) -> H) -> Option<(String, Result<Progress, Failed>)> {
    let repo = DUE.with(|d| d.borrow_mut().pop_front())?;
    let Some(h) = get(&repo) else {
        PLANS.with(|p| p.borrow_mut().remove(&repo));
        return Some((repo, Ok(Progress::Done)));
    };
    let result = step(&repo, &host_of(h.canister)).await;
    match result {
        Ok(Progress::More) => enqueue(&repo),
        Ok(Progress::Done) => {
            TRIES.with(|t| t.borrow_mut().remove(&repo));
        }
        Err(_) => {}
    }
    Some((repo, result))
}

/// The worker: what hosts returned settled first, then turns (`turn`)
/// until no repo is due. A repo's host is upgraded before its copy
/// begins, if it runs another module than the one carried here. A
/// failure is on the host's record; a call that did not go through, a
/// copy its owner does not pay for and one past the day's count are
/// tried again later (`backoff`), an answer that refused the site not
/// until the site changes.
#[cfg(target_arch = "wasm32")]
async fn work() {
    struct Working;
    impl Drop for Working {
        fn drop(&mut self) {
            WORKING.with(|w| w.set(false));
        }
    }
    let _working = Working;
    settle_all().await;
    while let Some(repo) = DUE.with(|d| d.borrow().front().cloned()) {
        if !PLANS.with(|p| p.borrow().contains_key(&repo)) {
            if let Some(h) = get(&repo) {
                if let Err(e) = upgrade(&repo, &h).await {
                    DUE.with(|d| d.borrow_mut().retain(|r| *r != repo));
                    failed(&repo, Failed::Call(e)).await;
                    continue;
                }
            }
        }
        if let Some((repo, Err(f))) = turn(Remote).await {
            failed(&repo, f).await;
        }
    }
}

/// A repo's copy failed: tried again later, unless the host refused the
/// site. A host that answered no call is looked at first: one the IC
/// shows with no module (it ran dry, and the IC took its code and what
/// it held) is marked for a fresh install, which the next try makes,
/// rather than called again as it is.
#[cfg(target_arch = "wasm32")]
async fn failed(repo: &str, f: Failed) {
    match f {
        Failed::Refused(_) => return,
        Failed::Call(_) => {
            if let Some(h) = get(repo) {
                let status: Result<StatusReply, String> = ic_dev_kit_rs::intercanister::call(management(), "canister_status", (Id { canister_id: h.canister },)).await;
                if status.is_ok_and(|s| s.module_hash.is_none()) {
                    emptied(repo);
                }
            }
        }
        Failed::Unpaid(_) | Failed::Later(_) => {}
    }
    let tries = TRIES.with(|t| {
        let mut t = t.borrow_mut();
        let n = t.entry(repo.to_string()).or_insert(0);
        *n += 1;
        *n
    });
    if !WAITING.with(|w| w.borrow_mut().insert(repo.to_string())) {
        return;
    }
    let repo = repo.to_string();
    ic_cdk_timers::set_timer(std::time::Duration::from_secs(backoff(tries)), async move {
        WAITING.with(|w| w.borrow_mut().remove(&repo));
        if get(&repo).is_some() {
            enqueue(&repo);
            arm();
        }
    });
}

/// The host holds no module, so nothing of what it was sent: its record
/// says so, and the next try installs the module and copies the site
/// whole.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
fn emptied(repo: &str) {
    if let Some(mut h) = get(repo) {
        h.module = String::new();
        (h.commit, h.manifest, h.domains) = (None, None, None);
        h.error = Some("the host held no module; it is installed again".into());
        save(repo, &h);
    }
}

/// Why a copy stopped: a call that did not go through, a copy the owner
/// does not pay for, or one past the day's count (each tried again
/// later), or an answer that refused it (on record until the site
/// changes).
#[derive(Debug, PartialEq, Eq)]
pub enum Failed {
    Call(String),
    Refused(String),
    Unpaid(String),
    Later(String),
}

/// Whether a copy has more steps to take.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Progress {
    More,
    Done,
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
    module_hash: Option<ByteBuf>,
}

/// What a site host holds, as the IC's `canister_status` tells this
/// canister, its controller: it answers for a host that is frozen, which
/// runs no call of its own. None if the read failed.
pub async fn cycles_of(canister: Principal) -> Option<u128> {
    #[cfg(target_arch = "wasm32")]
    {
        let status: Result<StatusReply, String> = ic_dev_kit_rs::intercanister::call(management(), "canister_status", (Id { canister_id: canister },)).await;
        status.ok().map(|s| u128::try_from(s.cycles.0).unwrap_or(u128::MAX))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = canister;
        None
    }
}

/// These hosts, each with what it holds, read from the IC all at once:
/// one after another, as until 2026-12-22, the reads of enough hosts
/// outlasted the bounded wait of the call that asked, and the authority
/// topped up none (an audit medium). No more than `SITE_HOST_PAGE` are
/// read at a time.
pub async fn read(hosts: Vec<(String, Principal)>) -> Vec<ic_git_types::git_side::SiteHostOf> {
    let mut out = Vec::with_capacity(hosts.len());
    for page in hosts.chunks(ic_git_types::git_side::SITE_HOST_PAGE) {
        let cycles = futures::future::join_all(page.iter().map(|(_, c)| cycles_of(*c))).await;
        out.extend(page.iter().zip(cycles).map(|((repo, canister), cycles)| ic_git_types::git_side::SiteHostOf { repo: repo.clone(), canister: *canister, cycles }));
    }
    out
}

/// What the hosts of these repos hold: a page of them at most, a repo
/// asked twice answered once, one with no host left out.
pub async fn read_page(repos: Vec<String>) -> Vec<ic_git_types::git_side::SiteHostOf> {
    let asked: BTreeSet<String> = repos.into_iter().take(ic_git_types::git_side::SITE_HOST_PAGE).collect();
    read(asked.into_iter().filter_map(|r| get(&r).map(|h| (r, h.canister))).collect()).await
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
    let _turn = host_turn(repo)?;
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
    let _turn = host_turn(repo)?;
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
            // they are the repo's, owed until the authority has taken them
            // back, which credits the owner by what arrives.
            if authority.is_some() {
                owe(repo, cycles);
                drop(_turn);
                settle(repo).await;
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

const OWED: &str = "sitehost-owed:";

/// The cycles hosts of this repo sent back here and the authority has
/// not taken yet.
pub fn owed(repo: &str) -> u64 {
    crate::kv::get_json(&format!("{OWED}{repo}")).unwrap_or(0)
}

fn set_owed(repo: &str, cycles: u64) {
    if cycles == 0 {
        crate::kv::remove(&format!("{OWED}{repo}"));
    } else {
        crate::kv::set_json(&format!("{OWED}{repo}"), &cycles);
    }
}

fn owe(repo: &str, cycles: u64) {
    set_owed(repo, owed(repo).saturating_add(cycles));
}

/// Hand the authority what is owed to the repo (`AuthoritySide::
/// site_host_returned`, the cycles with the call): it credits the owner
/// by what arrives. Taken off record before the call and put back if the
/// call did not go through, so the cycles go across once, whatever
/// becomes of the call that drained the host: until 2026-12-22 they went
/// straight from the host to the authority, which credited what the
/// turn-off then answered, and a turn-off that failed after the drain, or
/// whose answer was lost, left the owner without them. A call whose
/// answer was lost is counted as made: the call waits for its answer
/// however long, so the IC loses none, and counted the other way the
/// cycles could go twice. Answers what the authority took.
pub async fn settle(repo: &str) -> u64 {
    let cycles = owed(repo);
    if cycles == 0 {
        return 0;
    }
    set_owed(repo, 0);
    match crate::to_authority::site_host_returned(repo, cycles).await {
        Ok(_) => cycles,
        Err(ic_git_types::side::Failure::Lost(e)) => {
            ic_cdk::println!("site host of {repo}: {cycles} cycles sent to the authority, its answer lost ({e})");
            cycles
        }
        Err(_) => {
            owe(repo, cycles);
            0
        }
    }
}

/// `settle`, for every repo owed something: at the worker's start, so
/// after each upgrade and each change of a site.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
async fn settle_all() {
    for key in crate::kv::keys_with_prefix(OWED) {
        settle(&key[OWED.len()..]).await;
    }
}

/// Drain the host's cycles to this canister, owed to the repo from then
/// on (`owed`), stop and delete the host, and hand the authority what is
/// owed (`settle`). `Ok` with what the authority took; a repo with no
/// host has only what is still owed settled. A host too short of cycles
/// to send any back is deleted all the same. A call that fails part way
/// is made again: what was drained stays owed, and is handed over once.
pub async fn turn_off(repo: &str) -> Result<u64, String> {
    let Some(h) = get(repo) else { return Ok(settle(repo).await) };
    let turn = host_turn(repo)?;
    let me = ic_cdk::api::canister_self();
    let drained: Result<Result<u128, String>, String> = ic_dev_kit_rs::intercanister::call(h.canister, "drain", (me,)).await;
    match drained {
        Ok(Ok(n)) => owe(repo, u64::try_from(n).unwrap_or(u64::MAX)),
        // Drained by a call before this one, which then failed: stopped
        // since, it answers no drain, and holds what a drain leaves.
        _ if owed(repo) > 0 => {}
        other => {
            // Frozen, or with no module: what it holds is the freezing
            // reserve at most, which no call can move.
            let status: Result<StatusReply, String> = ic_dev_kit_rs::intercanister::call(management(), "canister_status", (Id { canister_id: h.canister },)).await;
            let cycles = status.map(|s| u128::try_from(s.cycles.0).unwrap_or(u128::MAX)).unwrap_or(u128::MAX);
            if cycles > 10_000_000_000 {
                return Err(format!("the site host's cycles could not be sent back ({other:?}); nothing was deleted, try again"));
            }
        }
    }
    ic_dev_kit_rs::intercanister::call::<_, ()>(management(), "stop_canister", (Id { canister_id: h.canister },))
        .await
        .map_err(|e| format!("stop_canister: {e}"))?;
    ic_dev_kit_rs::intercanister::call::<_, ()>(management(), "delete_canister", (Id { canister_id: h.canister },))
        .await
        .map_err(|e| format!("delete_canister: {e}"))?;
    forget(repo);
    PLANS.with(|p| p.borrow_mut().remove(repo));
    hosting_changed(repo);
    drop(turn);
    Ok(settle(repo).await)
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

/// The most copies a repo's host is begun in a day (of the IC's clock,
/// from midnight UTC): one every quarter of an hour. The bytes a copy
/// sends are its owner's to pay (`pay`); what begins one is not: the walk
/// of the bundle, the asks of what the host lacks. The count bounds that,
/// for a branch moved over and over, and for a copy that fails and is
/// tried again. One past it waits for the next day, and the host's record
/// says so.
pub const COPIES_PER_DAY: u32 = 96;

/// The most bytes of blobs one step of a copy sends, but that a step
/// sends one blob at least, whatever its size: what one site's copy does
/// before another's gets its turn.
pub const COPY_STEP: u64 = 16 << 20;

const DAY_NS: u64 = 86_400_000_000_000;
const METER: &str = "sitehost-meter:";

/// What a repo's copies have come to (`sitehost-meter:<repo>`), kept when
/// its host is turned off, so off and on again begins no new count.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
struct Meter {
    /// The copies begun on `day` (days since 1970, UTC).
    day: u64,
    copies: u32,
    /// The number of the last charge the authority answered; the next is
    /// asked under the one after it.
    seq: u64,
    /// A charge asked and not yet answered: asked again as it was, under
    /// the same number, which the authority charges once.
    asking: u64,
    /// Bytes charged and not yet sent: a copy that stops between its
    /// charge and its sends is not charged for them again.
    prepaid: u64,
}

fn meter(repo: &str) -> Meter {
    crate::kv::get_json(&format!("{METER}{repo}")).unwrap_or_default()
}

fn save_meter(repo: &str, m: &Meter) {
    crate::kv::set_json(&format!("{METER}{repo}"), m);
}

/// Count a copy begun for `repo` against the day's, or say why it waits.
fn count_copy(repo: &str) -> Result<(), String> {
    let mut m = meter(repo);
    let day = crate::clock::now_ns() / DAY_NS;
    if m.day != day {
        (m.day, m.copies) = (day, 0);
    }
    if m.copies >= COPIES_PER_DAY {
        return Err(format!("{repo}'s site host has been begun {} copies today (UTC), the most a day takes; the site is copied tomorrow", m.copies));
    }
    m.copies += 1;
    save_meter(repo, &m);
    Ok(())
}

/// One charge, asked of the authority under the number after the last
/// answered.
async fn ask(repo: &str, bytes: u64) -> Result<(), Failed> {
    let mut m = meter(repo);
    m.asking = bytes;
    save_meter(repo, &m);
    let answer = crate::to_authority::charge_copy(repo, m.seq + 1, bytes).await;
    let mut m = meter(repo);
    match answer {
        Ok(Ok(())) => {
            m.seq += 1;
            m.asking = 0;
            m.prepaid = m.prepaid.saturating_add(bytes);
            save_meter(repo, &m);
            Ok(())
        }
        Ok(Err(e)) => {
            m.asking = 0;
            save_meter(repo, &m);
            let e = format!("the copy waits for its owner to pay for it: {e}");
            if let Some(mut h) = get(repo) {
                h.error = Some(e.clone());
                save(repo, &h);
            }
            Err(Failed::Unpaid(e))
        }
        Err(ic_git_types::side::Failure::NotDelivered(e)) => {
            m.asking = 0;
            save_meter(repo, &m);
            Err(Failed::Call(format!("the authority was not asked to charge the copy ({e})")))
        }
        // It may have charged: asked again as it was, later.
        Err(f) => Err(Failed::Call(format!("the authority's answer to the copy's charge was lost ({f})"))),
    }
}

/// Have the repo's owner pay for `bytes` about to be sent to its host,
/// before any is: the authority charges them (`AuthoritySide::
/// charge_copy`), and its refusal stops the copy with nothing sent. Bytes
/// charged before and not yet sent count first (`Meter::prepaid`).
async fn pay(repo: &str, bytes: u64) -> Result<(), Failed> {
    let asking = meter(repo).asking;
    if asking > 0 {
        ask(repo, asking).await?;
    }
    let mut need = bytes.saturating_sub(meter(repo).prepaid);
    while need > 0 {
        let piece = need.min(ic_git_types::git_side::MAX_COPY_CHARGE_BYTES);
        ask(repo, piece).await?;
        need -= piece;
    }
    Ok(())
}

/// `bytes` that were paid for have been sent.
fn sent(repo: &str, bytes: u64) {
    let mut m = meter(repo);
    m.prepaid = m.prepaid.saturating_sub(bytes);
    save_meter(repo, &m);
}

/// What a page costs to stage: its url and path, and its id and size.
fn page_bytes(p: &Page) -> usize {
    p.url.len() + p.path.len() + 64
}

/// A copy under way, between its steps: the commit and the hash of its
/// pages, the blobs the host still lacks (id and size), and what it has
/// sent. The pages themselves are not kept: the last step reads them
/// again, and begins again if the site has changed meanwhile.
struct Plan {
    commit: String,
    manifest: [u8; 32],
    lacking: VecDeque<(ByteBuf, u64)>,
    sent_blobs: u64,
    sent_bytes: u64,
    instructions: u64,
}

/// Copy the site to its host: what it lacks, then the pages and the
/// commit, every step of it (`step`) one after another. Nothing is sent
/// when the host has this commit's pages already. A site that serves no
/// commit (its last approval withdrawn, its threshold raised past its
/// votes, its branch deleted: what `/site/` then answers is no page of
/// it) has its host cleared, so the host does not go on serving a commit
/// the site no longer does.
pub async fn sync<H: Host>(repo: &str, host: &H) -> Result<(), Failed> {
    while step(repo, host).await? == Progress::More {}
    Ok(())
}

/// One step of the repo's copy, its turn taken: each sends the site's
/// domains if they are not the ones the host took last; the first finds
/// what the host lacks (`begin`), each next one
/// sends up to `COPY_STEP` bytes of blobs, paid for first (`send_some`),
/// and the last stages the pages and names the commit (`finish`). A step
/// that fails drops the copy's plan: tried again, it begins by asking the
/// host what it lacks, which is no blob it was sent before.
pub async fn step<H: Host>(repo: &str, host: &H) -> Result<Progress, Failed> {
    let _turn = host_turn(repo).map_err(Failed::Call)?;
    let start = instructions();
    let plan = PLANS.with(|p| p.borrow_mut().remove(repo));
    // At every step: a list changed while the copy waits its next turn
    // asks for no turn of its own (the repo is in the queue already), and
    // the commit and the pages, which the last step reads again, do not
    // show it.
    send_domains(repo, host).await?;
    let Some(mut plan) = plan else {
        let Some(mut plan) = begin(repo, host).await? else { return Ok(Progress::Done) };
        plan.instructions = instructions().saturating_sub(start);
        PLANS.with(|p| p.borrow_mut().insert(repo.to_string(), plan));
        return Ok(Progress::More);
    };
    if plan.lacking.is_empty() {
        return finish(repo, host, plan, start).await;
    }
    send_some(repo, host, &mut plan).await?;
    plan.instructions += instructions().saturating_sub(start);
    PLANS.with(|p| p.borrow_mut().insert(repo.to_string(), plan));
    Ok(Progress::More)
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

/// A failure the host's record keeps: an answer that refused the site.
fn refused(repo: &str, e: String) -> Failed {
    if let Some(mut h) = get(repo) {
        h.error = Some(e.clone());
        save(repo, &h);
    }
    Failed::Refused(e)
}

/// A copy's first step: what the host lacks of the site as it is served
/// now. `None` when there is nothing to copy: the host has this commit's
/// pages, or the site serves no commit and the host was cleared.
async fn begin<H: Host>(repo: &str, host: &H) -> Result<Option<Plan>, Failed> {
    let (commit, pages) = match pages(repo) {
        Ok(Some(p)) => p,
        Ok(None) => {
            let Some(h) = get(repo) else { return Ok(None) };
            if h.commit.is_none() && h.manifest.as_deref() == Some(cleared().as_str()) && h.error.is_none() {
                return Ok(None);
            }
            host.clear().await.map_err(Failed::Call)?.map_err(|e| refused(repo, e))?;
            set_unsure(repo, false);
            if let Some(mut h) = get(repo) {
                h.commit = None;
                h.manifest = Some(cleared());
                h.error = None;
                (h.sent_blobs, h.sent_bytes, h.instructions) = (0, 0, 0);
                save(repo, &h);
            }
            return Ok(None);
        }
        Err(e) => return Err(refused(repo, e)),
    };
    let manifest = manifest_hash(&pages);
    let Some(mut h) = get(repo) else { return Ok(None) };
    if h.commit.as_deref() == Some(commit.as_str()) && h.manifest.as_deref() == Some(hex::encode(manifest).as_str()) && h.error.is_none() {
        return Ok(None);
    }
    // Before anything that can make the copy wait: a host that may serve
    // a commit the voters do not approve serves nothing first.
    if may_serve_unapproved(repo, &h) {
        host.clear().await.map_err(Failed::Call)?.map_err(|e| refused(repo, e))?;
        set_unsure(repo, false);
        let Some(mut now) = get(repo) else { return Ok(None) };
        now.commit = None;
        now.manifest = Some(cleared());
        save(repo, &now);
        h = now;
    }
    if let Err(e) = count_copy(repo) {
        h.error = Some(e.clone());
        save(repo, &h);
        return Err(Failed::Later(e));
    }
    // Until this copy ends the host's state is not known: one that
    // stops part way, or whose answer is lost, is not taken for cleared.
    if h.manifest.is_some() {
        h.manifest = None;
        save(repo, &h);
    }
    let mut blobs: Vec<(ByteBuf, u64)> = Vec::new();
    let mut seen = BTreeSet::new();
    for p in &pages {
        if seen.insert(p.oid.clone()) {
            blobs.push((p.oid.clone(), p.size));
        }
    }
    let mut lacking = VecDeque::new();
    for ask in blobs.chunks(ASK) {
        let lacks: BTreeSet<ByteBuf> = host.missing(ask.to_vec()).await.map_err(Failed::Call)?.into_iter().collect();
        // Only what was asked about, at the size the site has it: the
        // sizes are what the owner is charged by.
        lacking.extend(ask.iter().filter(|(oid, _)| lacks.contains(oid)).cloned());
    }
    Ok(Some(Plan { commit, manifest, lacking, sent_blobs: 0, sent_bytes: 0, instructions: 0 }))
}

/// Whether the host of a repo that requires votes may be serving a
/// commit they do not approve now: the one on its record is out of the
/// approved set (its approval withdrawn, and the site back at an older
/// approved commit, or on to a newer), or it may serve another than its
/// record's (`unsure`), whichever that is. The copy that replaces it can wait, for its owner to
/// pay (`pay`), for the next day (`count_copy`), for the steps of a large
/// site, and until 2026-12 the host served the withdrawn commit all that
/// while, at the site's domains, where this canister had stopped at
/// once. It is cleared first: it serves nothing until the copy ends, and
/// is sent the site whole, at its owner's cost. A move from one approved
/// commit to another clears nothing.
fn may_serve_unapproved(repo: &str, h: &SiteHost) -> bool {
    let Some(approved) = crate::mirror::approved(repo) else { return false };
    unsure(repo) || h.commit.as_ref().is_some_and(|hex| !store::parse_oid(hex).is_ok_and(|c| approved.contains(&c)))
}

/// A step of blobs: the next the host lacks, up to `COPY_STEP` bytes of
/// them and one at least, paid for and then sent, a chunk a call, each
/// inflated once.
async fn send_some<H: Host>(repo: &str, host: &H, plan: &mut Plan) -> Result<(), Failed> {
    let mut batch = Vec::new();
    let mut bytes = 0u64;
    while let Some((_, size)) = plan.lacking.front() {
        if !batch.is_empty() && bytes.saturating_add(*size) > COPY_STEP {
            break;
        }
        bytes = bytes.saturating_add(*size);
        batch.extend(plan.lacking.pop_front());
    }
    pay(repo, bytes).await?;
    for (oid, _) in &batch {
        let id = (oid.len() == 20).then(|| store::Oid::try_from(oid.as_slice()).ok()).flatten();
        let Some(o) = id.and_then(|id| store::get_object_stored(&id)) else {
            return Err(refused(repo, format!("blob {} is not in this canister's store", hex::encode(oid))));
        };
        let body = o.content();
        for i in 0..chunk_count(body.len()) {
            let bytes = ByteBuf::from(body[chunk_span(body.len(), i)].to_vec());
            let len = bytes.len() as u64;
            let put = Put { oid: oid.clone(), size: body.len() as u64, chunk: i as u32, bytes };
            host.put(put).await.map_err(Failed::Call)?.map_err(|e| refused(repo, e))?;
            sent(repo, len);
        }
        plan.sent_blobs += 1;
        plan.sent_bytes += body.len() as u64;
    }
    Ok(())
}

/// A copy's last step: the pages, paid for and staged in batches, and
/// the commit. The site is read again; one that is no longer the commit
/// the plan was made for has its copy begun again.
async fn finish<H: Host>(repo: &str, host: &H, plan: Plan, start: u64) -> Result<Progress, Failed> {
    let call = Failed::Call;
    let (commit, pages) = match pages(repo) {
        Ok(Some(p)) => p,
        _ => return Ok(Progress::More),
    };
    let manifest = manifest_hash(&pages);
    if commit != plan.commit || manifest != plan.manifest {
        return Ok(Progress::More);
    }
    pay(repo, pages.iter().map(|p| page_bytes(p) as u64).sum()).await?;
    let mut batch: Vec<Page> = Vec::new();
    let mut bytes = 0;
    let mut first = true;
    for p in pages.iter().cloned() {
        let size = page_bytes(&p);
        if !batch.is_empty() && bytes + size > STAGE_BYTES {
            host.stage(Stage { reset: first, pages: std::mem::take(&mut batch) }).await.map_err(call)?.map_err(|e| refused(repo, e))?;
            sent(repo, bytes as u64);
            first = false;
            bytes = 0;
        }
        bytes += size;
        batch.push(p);
    }
    host.stage(Stage { reset: first, pages: batch }).await.map_err(call)?.map_err(|e| refused(repo, e))?;
    sent(repo, bytes as u64);
    let c = Commit { repo: repo.to_string(), commit: commit.clone(), pages: pages.len() as u32, manifest: ByteBuf::from(manifest.to_vec()) };
    let committed = match host.commit(c).await {
        Ok(answer) => answer,
        Err(e) => {
            // It may serve this commit now, or the one before.
            set_unsure(repo, true);
            return Err(call(e));
        }
    };
    committed.map_err(|e| refused(repo, e))?;
    set_unsure(repo, false);
    if let Some(mut h) = get(repo) {
        h.commit = Some(commit);
        h.manifest = Some(hex::encode(manifest));
        h.error = None;
        h.sent_blobs = plan.sent_blobs;
        h.sent_bytes = plan.sent_bytes;
        h.instructions = plan.instructions.saturating_add(instructions().saturating_sub(start));
        save(repo, &h);
    }
    Ok(Progress::Done)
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

    /// The authority, as far as a copy asks it: every charge it took
    /// (repo, number, bytes), and one it refuses or loses the answer of
    /// when told to. Stands in for the installed one on this thread.
    #[derive(Default)]
    struct Till {
        charges: RefCell<Vec<(String, u64, u64)>>,
        refuse: Cell<bool>,
        lose: Cell<bool>,
        returned: RefCell<Vec<(String, u64)>>,
        away: Cell<bool>,
    }

    impl Till {
        fn open() -> std::rc::Rc<Till> {
            let till = std::rc::Rc::new(Till::default());
            crate::to_authority::set_test_side(Some(till.clone()));
            till
        }

        /// The bytes charged for `repo` in all, a charge asked twice
        /// under one number counted once, as the authority counts it.
        fn charged(&self, repo: &str) -> u64 {
            let mut seen = BTreeSet::new();
            self.charges.borrow().iter().filter(|(r, seq, _)| r == repo && seen.insert(*seq)).map(|(_, _, b)| b).sum()
        }
    }

    impl ic_git_types::authority_side::AuthoritySide for Till {
        fn charge_copy<'a>(&'a self, repo: &'a str, seq: u64, bytes: u64) -> ic_git_types::side::Fut<'a, ic_git_types::side::Reply<Result<(), String>>> {
            use ic_git_types::side::{ready, Failure};
            if self.refuse.get() {
                return ready(Ok(Err("insufficient balance".into())));
            }
            self.charges.borrow_mut().push((repo.to_string(), seq, bytes));
            if self.lose.replace(false) {
                return ready(Err(Failure::Lost("timed out".into())));
            }
            ready(Ok(Ok(())))
        }
        fn site_host_returned<'a>(&'a self, repo: &'a str, cycles: u64) -> ic_git_types::side::Fut<'a, ic_git_types::side::Reply<u64>> {
            use ic_git_types::side::{ready, Failure};
            if self.away.get() {
                return ready(Err(Failure::NotDelivered("the authority is stopped".into())));
            }
            self.returned.borrow_mut().push((repo.to_string(), cycles));
            ready(Ok(cycles))
        }
        fn charge_push<'a>(&'a self, _: &'a str, _: ic_git_types::authority_side::PushCharge) -> ic_git_types::side::Fut<'a, ic_git_types::side::Reply<Result<(), String>>> {
            ic_git_types::side::ready(Ok(Ok(())))
        }
        fn submit_job<'a>(&'a self, _: u64, _: &'a str, _: &'a str, _: ic_git_types::deploy::Job) -> ic_git_types::side::Fut<'a, ic_git_types::side::Reply<Result<(), String>>> {
            ic_git_types::side::ready(Ok(Ok(())))
        }
        fn notify<'a>(&'a self, _: u64, _: ic_git_types::authority_side::Event) -> ic_git_types::side::Fut<'a, ic_git_types::side::Reply<()>> {
            ic_git_types::side::ready(Ok(()))
        }
        fn publish_git_record<'a>(&'a self, _: &'a str, _: &'a str) -> ic_git_types::side::Fut<'a, ic_git_types::side::Reply<Result<ic_git_types::authority_side::Published, String>>> {
            ic_git_types::side::ready(Ok(Err("none".into())))
        }
    }

    /// The site host module itself, called in this thread: what it was
    /// asked, by method. `fail_puts`: the next so many puts do not go
    /// through.
    #[derive(Default)]
    struct Local {
        asked: RefCell<Vec<&'static str>>,
        fail_puts: Cell<u32>,
        /// The next commit is made, and its answer lost.
        lose_commit: Cell<bool>,
    }

    impl Host for Local {
        fn missing<'a>(&'a self, blobs: Vec<(ByteBuf, u64)>) -> Fut<'a, Vec<ByteBuf>> {
            self.asked.borrow_mut().push("missing");
            Box::pin(async move { Ok(site_canister::missing_of(blobs)) })
        }
        fn put<'a>(&'a self, p: Put) -> Fut<'a, Result<bool, String>> {
            if self.fail_puts.get() > 0 {
                self.fail_puts.set(self.fail_puts.get() - 1);
                return Box::pin(async { Err("the host did not answer".to_string()) });
            }
            self.asked.borrow_mut().push("put");
            Box::pin(async move { Ok(site_canister::store::put(p)) })
        }
        fn stage<'a>(&'a self, s: Stage) -> Fut<'a, Result<u32, String>> {
            self.asked.borrow_mut().push("stage");
            Box::pin(async move { Ok(site_canister::stage_pages(s)) })
        }
        fn commit<'a>(&'a self, c: Commit) -> Fut<'a, Result<bool, String>> {
            self.asked.borrow_mut().push("commit");
            let lost = self.lose_commit.replace(false);
            Box::pin(async move {
                let made = site_canister::commit_staged(Principal::anonymous(), c);
                match lost {
                    true => Err("the answer was lost".to_string()),
                    false => Ok(made),
                }
            })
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
        // In git's order, as a tree is read (`object::tree_entries`).
        let mut entries = entries.to_vec();
        entries.sort_by_key(|(mode, name, _)| format!("{name}{}", if *mode == "40000" { "/" } else { "" }));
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
        let _till = Till::open();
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
        let _till = Till::open();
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

    /// The audit's medium: an approval withdrawn with another commit
    /// approved leaves the site with a commit to serve, so its host was
    /// not cleared but copied to, and a copy waits: for its owner to pay,
    /// for the next day. The host served the withdrawn commit meanwhile.
    /// It serves nothing from the first try on, and the site whole once
    /// the copy is paid for. A move between approved commits clears
    /// nothing.
    #[test]
    fn a_host_serves_no_commit_whose_approval_was_withdrawn_while_its_copy_waits() {
        let till = Till::open();
        store::create_repo("gov2").unwrap();
        crate::site::set_config("gov2", "dist".into()).unwrap();
        let mut seq = 0;
        let mut approve = |cs: &[&store::Oid]| {
            seq += 1;
            let keys = cs.iter().map(|c| crate::mirror::commit_key(c.as_slice())).collect();
            assert!(crate::mirror::set_approved("gov2", seq, Some(keys)));
            crate::site::advance("gov2");
        };
        let c1 = site("gov2", b"one");
        approve(&[&c1]);
        record_for_tests("gov2", Principal::anonymous());
        let host = Local::default();
        block_on(sync("gov2", &host)).unwrap();
        let live = || site_canister::status_now().commit;
        let get = |url: &str| site_canister::serve::http_request(url, "GET", None);
        assert_eq!(live(), Some(store::oid_hex(&c1)));

        // On to a second approved commit: copied, with no clear, and the
        // first served until the second is.
        let c2 = site("gov2", b"two");
        approve(&[&c1, &c2]);
        host.asked.borrow_mut().clear();
        block_on(sync("gov2", &host)).unwrap();
        assert!(!host.asked.borrow().contains(&"clear"), "{:?}", host.asked.borrow());
        assert_eq!(live(), Some(store::oid_hex(&c2)));

        // The second's approval withdrawn, and a third approved: the site
        // serves the third here. Its owner does not pay for the copy.
        let c3 = site("gov2", b"three");
        approve(&[&c1, &c3]);
        assert_eq!(crate::site::served_commit("gov2"), Ok(c3));
        till.refuse.set(true);
        host.asked.borrow_mut().clear();
        let e = block_on(sync("gov2", &host)).unwrap_err();
        assert!(matches!(e, Failed::Unpaid(_)), "{e:?}");
        assert_eq!(host.asked.borrow().first(), Some(&"clear"), "{:?}", host.asked.borrow());
        assert_eq!(live(), None, "the withdrawn commit is not served while the copy waits");
        assert_eq!(get("/").status_code, 404);
        assert_eq!(get_host("gov2").commit, None);
        // Tried again unpaid: cleared once, not each time.
        host.asked.borrow_mut().clear();
        assert!(block_on(sync("gov2", &host)).is_err());
        assert!(!host.asked.borrow().contains(&"clear"), "{:?}", host.asked.borrow());
        // Paid: the third, whole.
        till.refuse.set(false);
        block_on(sync("gov2", &host)).unwrap();
        assert_eq!(live(), Some(store::oid_hex(&c3)));
        assert_eq!(get("/app.js").body, b"three");

        // Withdrawn on the day's last copy, a fifth approved: the count
        // makes the copy wait, and the host serves nothing meanwhile.
        let mut m = meter("gov2");
        m.copies = COPIES_PER_DAY;
        save_meter("gov2", &m);
        let c5 = site("gov2", b"five");
        approve(&[&c1, &c5]);
        let e = block_on(sync("gov2", &host)).unwrap_err();
        assert!(matches!(e, Failed::Later(_)), "{e:?}");
        assert_eq!(live(), None);
        save_meter("gov2", &Meter::default());
        block_on(sync("gov2", &host)).unwrap();
        assert_eq!(live(), Some(store::oid_hex(&c5)));

        // The answer to a copy's last call lost: the host serves the
        // commit it was sent, and its record names the one before, which
        // stays approved. The one it serves withdrawn, it is cleared all
        // the same.
        let c6 = site("gov2", b"six");
        approve(&[&c5, &c6]);
        host.lose_commit.set(true);
        let e = block_on(sync("gov2", &host)).unwrap_err();
        assert!(matches!(e, Failed::Call(_)), "{e:?}");
        assert_eq!((live(), get_host("gov2").commit), (Some(store::oid_hex(&c6)), Some(store::oid_hex(&c5))));
        let c7 = site("gov2", b"seven");
        approve(&[&c5, &c7]);
        till.refuse.set(true);
        host.asked.borrow_mut().clear();
        assert!(block_on(sync("gov2", &host)).is_err());
        assert_eq!(host.asked.borrow().first(), Some(&"clear"), "{:?}", host.asked.borrow());
        assert_eq!(live(), None);
    }

    fn get_host(repo: &str) -> SiteHost {
        super::get(repo).unwrap()
    }

    #[test]
    fn a_refusal_is_on_record() {
        let _till = Till::open();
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
        let _till = Till::open();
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

        // A list that changes between a copy's steps goes with the next.
        site("dom", b"app, again");
        assert!(block_on(step("dom", &host)).unwrap() == Progress::More);
        crate::site::set_domains("dom", vec!["app.example".into()], vec!["app.example".into()]).unwrap();
        block_on(sync("dom", &host)).unwrap();
        assert_eq!(get_host("dom").domains, Some(vec!["app.example".to_string()]));
        let file = site_canister::serve::http_request("/.well-known/ic-domains", "GET", None);
        assert_eq!(file.body, b"app.example\n");
    }

    /// A site of `n` files of `size` bytes each under dist/, each file's
    /// bytes its own (`seed`), and the commit.
    fn big_site(repo: &str, n: u8, size: usize, seed: u8) -> store::Oid {
        let names: Vec<String> = (0..n).map(|i| format!("f{i:02}.bin")).collect();
        let blobs: Vec<store::Oid> = (0..n)
            .map(|i| {
                let mut b = vec![0u8; size];
                (b[0], b[1]) = (seed, i);
                store::put_object(ObjectType::Blob, &b)
            })
            .collect();
        let entries: Vec<(&str, &str, &store::Oid)> = names.iter().zip(&blobs).map(|(n, b)| ("100644", n.as_str(), b)).collect();
        let dist = tree(&entries);
        commit(repo, &tree(&[("40000", "dist", &dist)]))
    }

    fn hosted(repo: &str, canister: Principal) {
        store::create_repo(repo).unwrap();
        crate::mirror::ungated_for_tests(repo);
        crate::site::set_config(repo, "dist".into()).unwrap();
        record_for_tests(repo, canister);
    }

    /// The audit's medium: a branch moved back and forth between two
    /// large trees has the whole other tree sent each time, since the
    /// host keeps only the commit it serves. Every byte sent is charged
    /// to the owner before it goes: the blobs the host lacks and the
    /// pages staged. An owner who does not pay is sent nothing.
    #[test]
    fn a_copy_is_paid_for_by_the_byte_before_it_is_sent() {
        let till = Till::open();
        hosted("flip", Principal::anonymous());
        const MIB: usize = 1 << 20;
        let host = Local::default();
        let staged = |repo: &str| pages(repo).unwrap().unwrap().1.iter().map(|p| page_bytes(p) as u64).sum::<u64>();
        let mut charged = 0;
        for round in 0..4u8 {
            // A push of a few bytes moves the branch to the other tree.
            big_site("flip", 3, MIB, round % 2);
            block_on(sync("flip", &host)).unwrap();
            let h = get_host("flip");
            assert_eq!((h.sent_blobs, h.sent_bytes), (3, 3 * MIB as u64), "round {round}: the whole tree again");
            let now = till.charged("flip");
            assert_eq!(now - charged, h.sent_bytes + staged("flip"), "round {round}: each byte sent was charged");
            charged = now;
            assert_eq!(meter("flip").prepaid, 0, "and nothing charged was left unsent");
        }
        assert!(charged > 12 * MIB as u64, "four moves of the branch sent 12 MiB, at the owner's cost");

        // The owner's balance is spent: the next move sends nothing.
        till.refuse.set(true);
        big_site("flip", 3, MIB, 7);
        host.asked.borrow_mut().clear();
        let e = block_on(sync("flip", &host)).unwrap_err();
        assert!(matches!(&e, Failed::Unpaid(m) if m.contains("insufficient balance")), "{e:?}");
        assert!(!host.asked.borrow().contains(&"put"), "{:?}", host.asked.borrow());
        assert!(get_host("flip").error.unwrap().contains("waits for its owner to pay"));
        assert_eq!(till.charged("flip"), charged);
        // Paid again, it is copied.
        till.refuse.set(false);
        block_on(sync("flip", &host)).unwrap();
        assert_eq!(get_host("flip").error, None);
        assert_eq!(till.charged("flip") - charged, 3 * MIB as u64 + staged("flip"));
    }

    /// A copy that stops between its charge and its sends, or whose
    /// charge's answer is lost, is not charged twice: tried again, the
    /// bytes charged and not sent count first, the host is asked what it
    /// lacks (no blob it was sent before), and a charge asked again goes
    /// under its number, which the authority takes once.
    #[test]
    fn a_copy_tried_again_is_not_charged_twice() {
        let till = Till::open();
        hosted("again", Principal::anonymous());
        const MIB: usize = 1 << 20;
        big_site("again", 4, MIB, 1);
        let host = Local::default();
        // The second blob's put does not go through.
        host.fail_puts.set(1);
        let mut failures = 0;
        let staged = pages("again").unwrap().unwrap().1.iter().map(|p| page_bytes(p) as u64).sum::<u64>();
        // The charge of the pages loses its answer once, too.
        loop {
            match block_on(sync("again", &host)) {
                Ok(()) => break,
                Err(Failed::Call(_)) => failures += 1,
                Err(e) => panic!("{e:?}"),
            }
            if failures == 1 {
                till.lose.set(true);
            }
            assert!(failures < 5);
        }
        assert_eq!(failures, 2, "the put, then the lost answer");
        assert_eq!(get_host("again").error, None);
        assert_eq!(till.charged("again"), 4 * MIB as u64 + staged, "each byte once");
        let puts = host.asked.borrow().iter().filter(|m| **m == "put").count();
        assert_eq!(puts, 4, "and each blob sent once");
        assert_eq!(meter("again").prepaid, 0);
    }

    /// A site host that takes every put and remembers what it holds, one
    /// of several by canister: for the worker's turns.
    struct Fake {
        id: Principal,
        held: std::rc::Rc<RefCell<BTreeSet<(Principal, ByteBuf)>>>,
        log: std::rc::Rc<RefCell<Vec<(Principal, &'static str)>>>,
    }

    impl Host for Fake {
        fn missing<'a>(&'a self, blobs: Vec<(ByteBuf, u64)>) -> Fut<'a, Vec<ByteBuf>> {
            let held = self.held.borrow();
            let lacks = blobs.into_iter().map(|(o, _)| o).filter(|o| !held.contains(&(self.id, o.clone()))).collect();
            Box::pin(async move { Ok(lacks) })
        }
        fn put<'a>(&'a self, p: Put) -> Fut<'a, Result<bool, String>> {
            self.log.borrow_mut().push((self.id, "put"));
            self.held.borrow_mut().insert((self.id, p.oid));
            Box::pin(async { Ok(Ok(true)) })
        }
        fn stage<'a>(&'a self, _: Stage) -> Fut<'a, Result<u32, String>> {
            Box::pin(async { Ok(Ok(0)) })
        }
        fn commit<'a>(&'a self, _: Commit) -> Fut<'a, Result<bool, String>> {
            self.log.borrow_mut().push((self.id, "commit"));
            Box::pin(async { Ok(Ok(true)) })
        }
        fn clear<'a>(&'a self) -> Fut<'a, Result<(), String>> {
            Box::pin(async { Ok(Ok(())) })
        }
        fn set_domains<'a>(&'a self, _: Vec<String>) -> Fut<'a, Result<(), String>> {
            Box::pin(async { Ok(Ok(())) })
        }
    }

    /// The worker gives each repo due one step in turn: a small site's
    /// copy, due behind a large one's, is done while the large one is
    /// still being sent, having waited one step at a time. Until
    /// 2026-12-22 it waited for the whole of it.
    #[test]
    fn a_large_copy_does_not_hold_up_another_sites() {
        let _till = Till::open();
        let (big, small) = (Principal::from_slice(&[1; 10]), Principal::from_slice(&[2; 10]));
        hosted("rr-big", big);
        hosted("rr-small", small);
        // 40 MiB in 5 MiB files: three steps of blobs, `COPY_STEP` each.
        big_site("rr-big", 8, 5 << 20, 1);
        site("rr-small", b"app");
        let held = std::rc::Rc::new(RefCell::new(BTreeSet::new()));
        let log = std::rc::Rc::new(RefCell::new(Vec::new()));
        let host_of = |id: Principal| Fake { id, held: held.clone(), log: log.clone() };
        enqueue("rr-big");
        enqueue("rr-small");
        let mut turns = Vec::new();
        while let Some((repo, result)) = block_on(turn(host_of)) {
            turns.push((repo, result.unwrap()));
            assert!(turns.len() < 20);
        }
        let order: Vec<&str> = turns.iter().map(|(r, _)| r.as_str()).collect();
        assert_eq!(order, ["rr-big", "rr-small", "rr-big", "rr-small", "rr-big", "rr-small", "rr-big", "rr-big"], "{turns:?}");
        assert_eq!(turns[5], ("rr-small".to_string(), Progress::Done));
        assert_eq!(turns[7], ("rr-big".to_string(), Progress::Done));
        // The small site was committed with two of the large one's
        // eight files still to send: it waited two of its steps.
        let log = log.borrow();
        let done = log.iter().position(|e| *e == (small, "commit")).unwrap();
        let sent_before = log[..done].iter().filter(|e| **e == (big, "put")).count();
        let chunks = chunk_count(5 << 20);
        assert_eq!(sent_before, 6 * chunks, "two steps of the large copy, {COPY_STEP} bytes each");
        assert_eq!(log.iter().filter(|e| **e == (big, "put")).count(), 8 * chunks);
        assert_eq!(get_host("rr-big").sent_blobs, 8);
    }

    /// A repo's host is begun so many copies a day: one past it waits,
    /// its record says why, and the day after it is copied.
    #[test]
    fn a_host_is_begun_so_many_copies_a_day() {
        let _till = Till::open();
        hosted("often", Principal::anonymous());
        crate::clock::set_test_now(500 * DAY_NS);
        let host = Local::default();
        for i in 0..COPIES_PER_DAY {
            site("often", format!("v{i}").as_bytes());
            block_on(sync("often", &host)).unwrap();
        }
        let last = site("often", b"one more");
        let e = block_on(sync("often", &host)).unwrap_err();
        assert!(matches!(&e, Failed::Later(m) if m.contains("the most a day takes")), "{e:?}");
        assert!(get_host("often").error.unwrap().contains("copied tomorrow"));
        assert_ne!(get_host("often").commit, Some(store::oid_hex(&last)));
        crate::clock::set_test_now(501 * DAY_NS);
        block_on(sync("often", &host)).unwrap();
        assert_eq!(get_host("often").commit, Some(store::oid_hex(&last)));
    }

    /// A failed copy is tried again after a minute, then two, doubling,
    /// and never more than an hour apart; a host the IC shows with no
    /// module has its record say so, so that the next try installs it and
    /// sends the site whole.
    #[test]
    fn a_failed_copy_backs_off_and_an_empty_host_is_installed_again() {
        let delays: Vec<u64> = (1..=9).map(backoff).collect();
        assert_eq!(delays, [60, 120, 240, 480, 960, 1920, 3600, 3600, 3600]);
        assert_eq!(backoff(0), 60);
        assert_eq!(backoff(u32::MAX), 3600);

        record_for_tests("dry", Principal::anonymous());
        let mut h = get_host("dry");
        (h.module, h.commit, h.manifest, h.domains) = ("abc".into(), Some("c".into()), Some("m".into()), Some(vec!["a.example".into()]));
        save("dry", &h);
        emptied("dry");
        let h = get_host("dry");
        assert_eq!((h.module.as_str(), h.commit, h.manifest, h.domains), ("", None, None, None));
        assert!(h.error.unwrap().contains("installed again"));
    }

    /// What a host sent back stays owed to its repo until the authority
    /// has taken it, and is handed over once: a call that does not go
    /// through leaves it owed, to be made again.
    #[test]
    fn what_a_host_returned_is_owed_until_the_authority_takes_it() {
        let till = Till::open();
        owe("back", 900);
        owe("back", 100);
        till.away.set(true);
        assert_eq!(block_on(settle("back")), 0);
        assert_eq!(owed("back"), 1_000, "still owed");
        till.away.set(false);
        block_on(settle_all());
        assert_eq!(owed("back"), 0);
        assert_eq!(block_on(settle("back")), 0, "once");
        assert_eq!(*till.returned.borrow(), [("back".to_string(), 1_000)]);
        // A repo with no host has what is owed settled by a turn-off.
        owe("back", 5);
        assert_eq!(block_on(turn_off("back")), Ok(5));
    }

    /// The authority asks about a page of repos at most, and is answered
    /// for the ones with a host, each once.
    #[test]
    fn hosts_are_read_a_page_at_a_time() {
        let page = ic_git_types::git_side::SITE_HOST_PAGE;
        let mut asked = vec!["no-host".to_string()];
        for i in 0..page + 5 {
            let repo = format!("page-{i:03}");
            record_for_tests(&repo, Principal::from_slice(&[i as u8; 10]));
            asked.push(repo.clone());
            asked.push(repo);
        }
        let answered = block_on(read_page(asked));
        assert!(answered.len() <= page && answered.len() >= page / 2 - 1, "{}", answered.len());
        let mut repos: Vec<&String> = answered.iter().map(|h| &h.repo).collect();
        repos.dedup();
        assert_eq!(repos.len(), answered.len(), "each once");
        assert!(answered.iter().all(|h| h.repo != "no-host" && get(&h.repo).unwrap().canister == h.canister));
        let all = block_on(read(list().into_iter().map(|(r, h)| (r, h.canister)).collect()));
        assert_eq!(all.len(), page + 5, "the whole list is every host");
    }
}
