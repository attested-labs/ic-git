//! The money of site hosts, by this canister's own record
//! (docs/TENANCY.md, "Site hosts"; docs/CANISTER_SPLIT.md, section 6.3).
//!
//! A site host is a canister the git side creates and alone controls, and
//! the repo's owner pays for through this one: its creation, a top-up when
//! it runs low, and back to the owner what it held when it is turned off.
//! Until 2026-12-22 each of those moved cycles on the git side's word: the
//! hourly top-up deposited a trillion to every canister the git side
//! listed, for any repo, as often as it was listed, and a turn-off
//! credited the owner whatever number the git side answered (an audit
//! high). A git canister that was not what it should be could so empty
//! this canister, and mint balance.
//!
//! Now this side keeps a record for each repo (`HostRecord`):
//!
//! - **the canister**, learned when the owner's `set_site_host` paid for
//!   it, or adopted once from the git side's list for a host made before
//!   the record was kept (`adopt`);
//! - **what the owner has paid in** for the repo's host and not had back:
//!   the creation, by the IC's count of the cycles the git side kept, and
//!   each top-up. Cycles that come back (`returned`) are credited up to
//!   that and no further, and they are counted as they arrive, in the
//!   call that carries them, not by what any answer says;
//! - **when it was last topped up**, and how often that day.
//!
//! The tick (`top_up`) then deposits only to a repo's recorded canister,
//! at most once a tick, at most `TOP_UPS_PER_DAY` a day, never when it
//! would leave this canister's liquid balance under its floor, at most
//! `OWN_TOP_UPS_PER_TICK` a tick from this canister's own cycles (an
//! exempt repo's), and only once the IC itself (`canister_info`) says the
//! git canister is the host's one controller. The git side is asked only
//! what the hosts on record hold, a page at a time; an answer that names
//! anything else is ignored, and on record (`failure`).
//!
//! What is left to a git canister that is not what it should be: it
//! reads the cycles, so it can call a recorded host empty and have it
//! topped up `TOP_UPS_PER_DAY` a day at its owner's cost, into a canister
//! it controls.

use crate::clock::now_ns;
use crate::funding::TopUpFailure;
use crate::peer::CanisterInfo;
use candid::{CandidType, Principal};
use ic_git_types::git_side::{SiteHostOf, SITE_HOST_FLOOR, SITE_HOST_PAGE, SITE_HOST_TOP_UP};
use ic_git_types::side::Failure;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Each repo's record, under this prefix and its name.
const PREFIX: &str = "funding:host:";
/// The last repo a tick asked about, when it did not reach the end.
const CURSOR_KEY: &str = "funding:hosts:cursor";
/// Set once the hosts made before the record have been adopted.
const ADOPTED_KEY: &str = "funding:hosts:adopted";
/// The last tick that ignored an answer or could not top a host up.
const FAILED_KEY: &str = "funding:hosts:failed";

/// The most top-ups one repo's host gets in a day (of the IC's clock,
/// from midnight UTC). A top-up is a trillion cycles, which holds 90 GiB
/// for a day on a 13-node subnet, and a host is created with what the
/// benchmark's site stores for ten years (docs/LARGE_SITES.md, section
/// 6): no host this canister pays for burns one in a day. This side
/// cannot read what a host holds (only its controller can), so the count
/// is what bounds a git canister that calls a host empty when it is not.
pub const TOP_UPS_PER_DAY: u32 = 1;

/// The most top-ups one tick pays from this canister's own cycles: the
/// hosts of exempt repos (an operator's, an ownerless one's), which
/// nobody's balance pays for.
pub const OWN_TOP_UPS_PER_TICK: u32 = 2;

/// The most pages (`SITE_HOST_PAGE` repos each) one tick asks about. With
/// more hosts on record than that, the next tick goes on where this one
/// stopped (`CURSOR_KEY`).
pub const PAGES_PER_TICK: usize = 8;

/// The most hosts one tick adopts: each is a `canister_info` call.
const ADOPTED_PER_TICK: usize = 100;

const DAY_NS: u64 = 86_400_000_000_000;

/// What this canister has on record of a repo's site host
/// (`get_site_host_record`).
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct HostRecord {
    /// The host, while the repo has one; none once it was turned off.
    #[serde(default)]
    pub canister: Option<Principal>,
    /// The cycles the repo's owner has paid for its host (its creation,
    /// its top-ups) and not had back: the most a return credits.
    #[serde(default)]
    pub paid: u64,
    /// Taken from the git side's list, having been made before this
    /// record was kept: what its creation cost is not counted in `paid`.
    #[serde(default)]
    pub adopted: bool,
    /// When the IC last said the git canister alone controls it; 0 if it
    /// was never asked.
    #[serde(default)]
    pub confirmed_ns: u64,
    /// The top-ups of the day `top_up_day` (days since 1970, UTC).
    #[serde(default)]
    pub top_up_day: u64,
    #[serde(default)]
    pub top_ups_that_day: u32,
    /// The last top-up, and what the top-ups came to in all.
    #[serde(default)]
    pub last_top_up_ns: u64,
    #[serde(default)]
    pub topped_up: u64,
}

fn key(repo: &str) -> String {
    format!("{PREFIX}{repo}")
}

pub fn get(repo: &str) -> Option<HostRecord> {
    crate::kv::get_json(&key(repo))
}

fn save(repo: &str, r: &HostRecord) {
    crate::kv::set_json(&key(repo), r);
}

/// The repos with a host on record, in key order.
fn hosted() -> Vec<String> {
    crate::kv::keys_with_prefix(PREFIX)
        .into_iter()
        .filter(|k| crate::kv::get_json::<HostRecord>(k).is_some_and(|r| r.canister.is_some()))
        .map(|k| k[PREFIX.len()..].to_string())
        .collect()
}

/// The owner was charged `cycles` for the repo's host: counted before
/// they are sent, so cycles that come back while the call is still out
/// (a creation the IC refused) find them on record.
pub fn paid_in(repo: &str, cycles: u64) {
    let mut r = get(repo).unwrap_or_default();
    r.paid = r.paid.saturating_add(cycles);
    save(repo, &r);
}

/// The owner was given back `cycles` of a charge that `paid_in` counted.
pub fn paid_back(repo: &str, cycles: u64) {
    if let Some(mut r) = get(repo) {
        r.paid = r.paid.saturating_sub(cycles);
        save(repo, &r);
    }
}

/// The repo's host is `canister`, as the git side answered the owner's
/// paid turn-on.
pub fn turned_on(repo: &str, canister: Principal) {
    let mut r = get(repo).unwrap_or_default();
    if r.canister != Some(canister) {
        r.canister = Some(canister);
        r.confirmed_ns = 0;
    }
    save(repo, &r);
}

/// The repo's host is gone. What its owner paid in stays on record: the
/// cycles it held may still be on their way (`returned`).
pub fn turned_off(repo: &str) {
    if let Some(mut r) = get(repo) {
        r.canister = None;
        r.confirmed_ns = 0;
        save(repo, &r);
    }
}

/// `arrived` cycles came back from the git side for the repo's host, and
/// this canister took them: the repo's owner is credited with them, up to
/// what the record says they paid in and have not had back. A repo with
/// no record, or no owner, credits nobody: the cycles are this
/// canister's own, as the ones an operator's host was made with were.
/// Answers the credit.
pub fn returned(repo: &str, arrived: u64) -> u64 {
    let Some(mut r) = get(repo) else { return 0 };
    let Some(owner) = crate::tenancy::meta(repo).and_then(|m| m.owner) else { return 0 };
    let credit = arrived.min(r.paid);
    if credit == 0 {
        return 0;
    }
    r.paid -= credit;
    save(repo, &r);
    crate::tenancy::refund(&owner, credit);
    credit
}

/// The last tick that ignored an answer or could not top a host up.
pub fn failure() -> Option<TopUpFailure> {
    crate::kv::get_json(FAILED_KEY)
}

fn record_failure(error: String) -> String {
    crate::kv::set_json(FAILED_KEY, &TopUpFailure { at_ns: now_ns(), error: error.clone() });
    error
}

thread_local! {
    /// A tick is between its asks: the next waits for the next timer.
    static IN_FLIGHT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct Tick;

impl Tick {
    fn begin() -> Option<Tick> {
        IN_FLIGHT.with(|f| (!f.replace(true)).then(|| Tick))
    }
}

impl Drop for Tick {
    fn drop(&mut self) {
        IN_FLIGHT.with(|f| f.set(false));
    }
}

/// The rule a host must meet before a cycle is deposited to it: the IC
/// says the git canister is its one controller. A canister anyone else
/// controls, or controls too, could send away what it is given.
fn sole_controller(host: Principal, git: Principal, info: &CanisterInfo) -> Result<(), String> {
    if info.controllers[..] == [git] {
        Ok(())
    } else {
        Err(format!("{host} is not controlled by the git canister alone ({} controllers)", info.controllers.len()))
    }
}

/// Take on record, once, the hosts made before the record was kept: each
/// one the git side lists for a repo this side knows and has no record
/// of, if the IC says the git canister alone controls it. What its
/// creation cost is not counted as paid in: until 2026-12-22 an
/// operator's call and an exempt repo made a host from this canister's
/// own cycles, and nothing on record says which host was paid for by
/// whom, so no turn-off of an adopted host credits its creation (its
/// top-ups from now on are counted). The cycles still come back to this
/// canister, and an operator who knows the owner paid can deposit them
/// for the owner (`deposit_for`).
/// The list is the git side's word this one time; after it, a host comes
/// on record only through its owner's `set_site_host`.
async fn adopt(git: Principal, info: &impl AsyncFn(Principal) -> Result<CanisterInfo, String>, notes: &mut Vec<String>) {
    if crate::kv::get_json::<bool>(ADOPTED_KEY) == Some(true) {
        return;
    }
    let list = match crate::to_git::site_hosts().await {
        Ok(l) => l,
        Err(f) => {
            notes.push(format!("the git side did not list its site hosts, to adopt them ({f})"));
            return;
        }
    };
    let mut asked = 0;
    for h in list {
        if !crate::tenancy::repo_exists(&h.repo) || get(&h.repo).is_some() {
            continue;
        }
        if asked == ADOPTED_PER_TICK {
            // The rest at the next tick.
            return;
        }
        asked += 1;
        match info(h.canister).await.and_then(|i| sole_controller(h.canister, git, &i)) {
            Ok(()) if get(&h.repo).is_none() => {
                save(&h.repo, &HostRecord { canister: Some(h.canister), adopted: true, confirmed_ns: now_ns(), ..HostRecord::default() });
            }
            Ok(()) => {}
            Err(e) => notes.push(format!("{}'s listed host was not adopted: {e}", h.repo)),
        }
    }
    crate::kv::set_json(ADOPTED_KEY, &true);
}

/// Why a host was not topped up: this one alone, or no more this tick.
enum Not {
    Skip(String),
    Stop(String),
}

/// One host's top-up, the git side having said it holds less than the
/// floor. `Ok(false)`: its owner cannot pay, and it is left as it is (it
/// freezes when it runs out, and serves again once topped up).
async fn top_up_one(
    repo: &str,
    canister: Principal,
    git: Principal,
    own: &impl Fn() -> u64,
    info: &impl AsyncFn(Principal) -> Result<CanisterInfo, String>,
    deposit: &impl AsyncFn(Principal, u64) -> Result<(), String>,
    own_paid: &mut u32,
) -> Result<bool, Not> {
    let day = now_ns() / DAY_NS;
    let today = |r: &HostRecord| if r.top_up_day == day { r.top_ups_that_day } else { 0 };
    let r = get(repo).unwrap_or_default();
    if today(&r) >= TOP_UPS_PER_DAY {
        return Err(Not::Skip(format!("{repo}'s host is under the floor again the day it was topped up; a day pays for {TOP_UPS_PER_DAY}")));
    }
    let exempt = crate::tenancy::is_exempt(repo);
    if exempt && *own_paid >= OWN_TOP_UPS_PER_TICK {
        return Err(Not::Skip(format!("{repo}'s host waits: a tick pays {OWN_TOP_UPS_PER_TICK} top-ups from this canister's own cycles")));
    }
    let floor = crate::tenancy::git_canister_floor();
    if own() < floor.saturating_add(SITE_HOST_TOP_UP) {
        return Err(Not::Stop(format!("this canister's liquid balance would be left under its floor ({floor}); no site host was topped up from {repo} on")));
    }
    info(canister).await.and_then(|i| sole_controller(canister, git, &i)).map_err(Not::Skip)?;
    let Ok(payer) = crate::tenancy::charge_action(repo, SITE_HOST_TOP_UP, "a site host's top-up") else {
        return Ok(false);
    };
    // The record again, after the await: the host may have been turned
    // off, or topped up by a tick an operator asked for.
    let mut r = get(repo).unwrap_or_default();
    if r.canister != Some(canister) || today(&r) >= TOP_UPS_PER_DAY {
        crate::tenancy::refund_action(payer, SITE_HOST_TOP_UP);
        return Ok(false);
    }
    // Counted before the deposit, as the charge is taken before it; and
    // paid in before it too, as a creation is: a host turned off while
    // the deposit is on its way may send these cycles back before this
    // goes on, and they are credited up to what is on record then.
    (r.top_up_day, r.top_ups_that_day, r.confirmed_ns) = (day, today(&r) + 1, now_ns());
    if payer.is_some() {
        r.paid = r.paid.saturating_add(SITE_HOST_TOP_UP);
    }
    save(repo, &r);
    if payer.is_none() {
        *own_paid += 1;
    }
    let sent = deposit(canister, SITE_HOST_TOP_UP).await;
    let mut r = get(repo).unwrap_or_default();
    if let Err(e) = sent {
        crate::tenancy::refund_action(payer, SITE_HOST_TOP_UP);
        if payer.is_some() {
            r.paid = r.paid.saturating_sub(SITE_HOST_TOP_UP);
        }
        if r.top_up_day == day {
            r.top_ups_that_day = r.top_ups_that_day.saturating_sub(1);
        }
        save(repo, &r);
        return Err(Not::Skip(format!("{repo}'s host was not topped up (deposit_cycles: {e}); its owner was refunded")));
    }
    r.last_top_up_ns = now_ns();
    r.topped_up = r.topped_up.saturating_add(SITE_HOST_TOP_UP);
    save(repo, &r);
    Ok(true)
}

/// The tick: each host on record that the git side says holds less than
/// `SITE_HOST_FLOOR` is topped up by `SITE_HOST_TOP_UP` from its repo's
/// owner's balance, under the rules at the top of this file. `git` is the
/// one controller a host must have, `own` this canister's liquid balance
/// as it stands, `info` the management canister's `canister_info`,
/// `deposit` its `deposit_cycles`. Answers how many hosts were topped up,
/// or what the tick ignored or could not do, which is on record too
/// (`failure`): the hosts it could top up, it did.
pub async fn top_up(
    git: Principal,
    own: &impl Fn() -> u64,
    info: &impl AsyncFn(Principal) -> Result<CanisterInfo, String>,
    deposit: &impl AsyncFn(Principal, u64) -> Result<(), String>,
) -> Result<u32, String> {
    let Some(_tick) = Tick::begin() else { return Ok(0) };
    let mut notes = Vec::new();
    adopt(git, info, &mut notes).await;

    // Where the tick before stopped, and round again from the start.
    let all = hosted();
    let cursor: Option<String> = crate::kv::get_json(CURSOR_KEY);
    let from = cursor.map_or(0, |c| all.partition_point(|r| *r <= c));
    let repos = if from < all.len() { &all[from..] } else { &all[..] };
    let mut reached = None;
    let (mut topped, mut own_paid) = (0, 0);
    // A git side from before `site_host_cycles` is asked for its whole
    // list instead, once, and each page read out of that.
    let mut whole: Option<Vec<SiteHostOf>> = None;
    'pages: for page in repos.chunks(SITE_HOST_PAGE).take(PAGES_PER_TICK) {
        let answers = match &whole {
            Some(list) => list.clone(),
            None => match crate::to_git::site_host_cycles(page.to_vec()).await {
                Ok(a) => a,
                Err(Failure::NotDelivered(first)) => match crate::to_git::site_hosts().await {
                    Ok(list) => whole.insert(list).clone(),
                    Err(f) => {
                        notes.push(format!("the git side did not say what its site hosts hold ({first}; {f})"));
                        break 'pages;
                    }
                },
                Err(f) => {
                    notes.push(format!("the git side did not say what its site hosts hold ({f})"));
                    break 'pages;
                }
            },
        };
        let mut seen = BTreeSet::new();
        for h in answers {
            if !page.contains(&h.repo) {
                // Not asked about: the whole list names every host, and
                // from a page's own answer it is on record.
                if whole.is_none() {
                    notes.push(format!("the git side answered for {}, which was not asked about", h.repo));
                }
                continue;
            }
            if get(&h.repo).and_then(|r| r.canister) != Some(h.canister) {
                notes.push(format!("the git side named {} as {}'s host, which is not the one on record", h.canister, h.repo));
                continue;
            }
            if !seen.insert(h.repo.clone()) {
                notes.push(format!("the git side answered for {} twice", h.repo));
                continue;
            }
            let Some(cycles) = h.cycles else {
                notes.push(format!("the git side did not read what {}'s host holds", h.repo));
                continue;
            };
            if cycles >= u128::from(SITE_HOST_FLOOR) {
                continue;
            }
            match top_up_one(&h.repo, h.canister, git, own, info, deposit, &mut own_paid).await {
                Ok(true) => topped += 1,
                Ok(false) => {}
                Err(Not::Skip(e)) => notes.push(e),
                Err(Not::Stop(e)) => {
                    notes.push(e);
                    break 'pages;
                }
            }
        }
        reached = page.last().cloned();
    }
    match reached {
        Some(r) if all.last() != Some(&r) => crate::kv::set_json(CURSOR_KEY, &r),
        _ => crate::kv::remove(CURSOR_KEY),
    }
    if notes.is_empty() {
        return Ok(topped);
    }
    let more = notes.len().saturating_sub(3);
    let mut error = notes.into_iter().take(3).collect::<Vec<_>>().join("; ");
    if more > 0 {
        error.push_str(&format!("; and {more} more"));
    }
    Err(record_failure(error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::executor::block_on;
    use ic_git_types::git_side::{GitSide, Paid, SiteHostChange, SITE_HOST_CYCLES};
    use ic_git_types::side::{ready, Fut, Reply};
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    const T: u64 = 1_000_000_000_000;

    /// A git side that answers whatever it is set to: the listing, each
    /// page (or none, as one from before pages), and a turn-on or -off.
    #[derive(Default)]
    struct Lying {
        list: RefCell<Vec<SiteHostOf>>,
        /// `None`: no `site_host_cycles`, as before 2026-12-22.
        pages: RefCell<Option<Vec<SiteHostOf>>>,
        /// Answer each page with the hosts of the repos asked only.
        honest_pages: Cell<bool>,
        asked: RefCell<Vec<Vec<String>>>,
        listed: Cell<u32>,
        change: RefCell<Option<Paid<Result<SiteHostChange, String>>>>,
        changes: RefCell<Vec<(String, bool, u64)>>,
    }

    impl GitSide for Lying {
        fn site_hosts<'a>(&'a self) -> Fut<'a, Reply<Vec<SiteHostOf>>> {
            self.listed.set(self.listed.get() + 1);
            ready(Ok(self.list.borrow().clone()))
        }
        fn site_host_cycles<'a>(&'a self, repos: Vec<String>) -> Fut<'a, Reply<Vec<SiteHostOf>>> {
            self.asked.borrow_mut().push(repos.clone());
            match &*self.pages.borrow() {
                None => ready(Err(Failure::NotDelivered("no update method site_host_cycles".into()))),
                Some(p) if self.honest_pages.get() => ready(Ok(p.iter().filter(|h| repos.contains(&h.repo)).cloned().collect())),
                Some(p) => ready(Ok(p.clone())),
            }
        }
        fn set_site_host<'a>(&'a self, repo: &'a str, on: bool, cycles: u64) -> Fut<'a, Reply<Paid<Result<SiteHostChange, String>>>> {
            self.changes.borrow_mut().push((repo.to_string(), on, cycles));
            ready(Ok(self.change.borrow().clone().expect("an answer set")))
        }
        fn set_deploy_configs<'a>(&'a self, _: &'a str, _: u64, _: ic_git_types::git_side::DeployConfigs) -> Fut<'a, Reply<()>> {
            ready(Ok(()))
        }
        fn set_push_policy<'a>(&'a self, _: &'a str, _: u64, _: ic_git_types::git_side::PushPolicy) -> Fut<'a, Reply<()>> {
            ready(Ok(()))
        }
        fn set_cover<'a>(&'a self, _: Principal, _: u64, _: ic_git_types::git_side::Cover) -> Fut<'a, Reply<()>> {
            ready(Ok(()))
        }
        fn set_approved<'a>(&'a self, _: &'a str, _: u64, _: Option<Vec<String>>, _: Option<ic_git_types::git_side::Retry>) -> Fut<'a, Reply<()>> {
            ready(Ok(()))
        }
        fn set_site<'a>(&'a self, _: &'a str, _: String) -> Fut<'a, Reply<Result<(), String>>> {
            ready(Ok(Ok(())))
        }
        fn set_site_domains<'a>(&'a self, _: &'a str, _: Vec<String>, _: Vec<String>) -> Fut<'a, Reply<Result<(), String>>> {
            ready(Ok(Ok(())))
        }
        fn site_domains<'a>(&'a self, _: &'a str) -> Fut<'a, Reply<Option<Vec<String>>>> {
            ready(Ok(None))
        }
        fn check_new_repo<'a>(&'a self, name: &'a str) -> Fut<'a, Reply<Result<String, String>>> {
            ready(Ok(Ok(name.to_string())))
        }
        fn create_repo<'a>(&'a self, _: &'a str) -> Fut<'a, Reply<Result<(), String>>> {
            ready(Ok(Ok(())))
        }
        fn has_commit<'a>(&'a self, _: &'a str, _: &'a ic_git_types::oid::Oid) -> Fut<'a, Reply<bool>> {
            ready(Ok(false))
        }
        fn standings<'a>(&'a self, _: &'a str, _: Vec<String>) -> Fut<'a, Reply<Vec<ic_git_types::git_side::Standing>>> {
            ready(Ok(Vec::new()))
        }
        fn record_artifact<'a>(&'a self, _: &'a str, _: ic_git_types::git_side::RecordKind) -> Fut<'a, Reply<Result<ic_git_types::git_side::Attested, String>>> {
            ready(Ok(Err("none".into())))
        }
        fn release_job<'a>(&'a self, _: &'a str) -> Fut<'a, Reply<Result<ic_git_types::git_side::Release, String>>> {
            ready(Ok(Err("none".into())))
        }
    }

    /// The world a tick runs in: the git canister, who controls each
    /// canister, what was deposited where.
    struct World {
        git: Principal,
        side: Rc<Lying>,
        controllers: RefCell<std::collections::BTreeMap<Principal, Vec<Principal>>>,
        infos: Cell<u32>,
        sent: RefCell<Vec<(Principal, u64)>>,
        refuse: Cell<bool>,
        /// What happens while a deposit is on its way.
        during: RefCell<Option<Box<dyn Fn()>>>,
        own: Cell<u64>,
    }

    impl World {
        /// A world of its own: the records, the cursor and the mark of
        /// other tests' are cleared, and the adoption counted as done
        /// unless the test is about it.
        fn new(adopted: bool) -> World {
            for k in crate::kv::keys_with_prefix("funding:host") {
                crate::kv::remove(&k);
            }
            crate::kv::set_json(ADOPTED_KEY, &adopted);
            crate::clock::set_test_now(1_000 * DAY_NS);
            let side = Rc::new(Lying { pages: RefCell::new(Some(Vec::new())), ..Lying::default() });
            crate::to_git::set_test_side(Some(side.clone()));
            World {
                git: Principal::from_slice(&[7; 10]),
                side,
                controllers: RefCell::new(Default::default()),
                infos: Cell::new(0),
                sent: RefCell::new(Vec::new()),
                refuse: Cell::new(false),
                during: RefCell::new(None),
                own: Cell::new(100 * T),
            }
        }

        /// A canister the git canister alone controls.
        fn host(&self, n: u8) -> Principal {
            let p = Principal::from_slice(&[n; 10]);
            self.controllers.borrow_mut().insert(p, vec![self.git]);
            p
        }

        fn tick(&self) -> Result<u32, String> {
            let own = || self.own.get();
            let info = async |c: Principal| -> Result<CanisterInfo, String> {
                self.infos.set(self.infos.get() + 1);
                let controllers = self.controllers.borrow().get(&c).cloned().ok_or(format!("canister_info of {c}: no such canister"))?;
                Ok(CanisterInfo { controllers, module_hash: Some(vec![1; 32]) })
            };
            let deposit = async |c: Principal, n: u64| -> Result<(), String> {
                if self.refuse.get() {
                    return Err("refused".into());
                }
                self.sent.borrow_mut().push((c, n));
                self.own.set(self.own.get() - n);
                if let Some(f) = self.during.borrow().as_ref() {
                    f();
                }
                Ok(())
            };
            block_on(top_up(self.git, &own, &info, &deposit))
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            crate::to_git::set_test_side(None);
        }
    }

    fn owned(repo: &str, n: u8) -> Principal {
        let owner = Principal::from_slice(&[n; 8]);
        crate::tenancy::credit(&owner, 100 * T);
        block_on(crate::tenancy::create_repo(repo, &owner, false)).unwrap();
        owner
    }

    fn of(repo: &str, canister: Principal, cycles: Option<u128>) -> SiteHostOf {
        SiteHostOf { repo: repo.into(), canister, cycles }
    }

    /// The audit's high: the tick pays only for what is on this side's
    /// record. A list that names a repo with no host on record, another
    /// canister than the recorded one, or a repo over and over, moves
    /// nothing and is on record as a failure; the recorded host under the
    /// floor is topped up, once, from its owner's balance.
    #[test]
    fn the_tick_tops_up_only_the_host_on_record_and_once() {
        let w = World::new(true);
        let owner = owned("h-rec", 31);
        let victim = owned("h-victim", 32);
        let host = w.host(41);
        let attacker = w.host(66);
        turned_on("h-rec", host);
        *w.side.pages.borrow_mut() = Some(vec![
            of("h-victim", attacker, Some(0)),
            of("h-rec", attacker, Some(0)),
            of("h-rec", host, Some(0)),
            of("h-rec", host, Some(0)),
            of("no-such-repo", attacker, Some(0)),
        ]);
        let (before, victims) = (crate::tenancy::balance(&owner), crate::tenancy::balance(&victim));
        let e = w.tick().unwrap_err();
        assert_eq!(*w.sent.borrow(), [(host, SITE_HOST_TOP_UP)], "the recorded host, once");
        assert_eq!(crate::tenancy::balance(&owner), before - SITE_HOST_TOP_UP);
        assert_eq!(crate::tenancy::balance(&victim), victims, "a repo with no host on record pays nothing");
        assert!(e.contains("not asked about") && e.contains("not the one on record"), "{e}");
        assert_eq!(failure().map(|f| f.error), Some(e), "on record");
        let r = get("h-rec").unwrap();
        assert_eq!((r.paid, r.topped_up, r.top_ups_that_day), (SITE_HOST_TOP_UP, SITE_HOST_TOP_UP, 1));
        assert!(r.confirmed_ns > 0 && r.last_top_up_ns > 0);
        assert_eq!(get("h-victim"), None);
    }

    /// A host turned off while its top-up is on its way: the cycles that
    /// come back, the top-up among them, are the owner's again, and a
    /// deposit that fails leaves what was paid in as it was.
    #[test]
    fn a_top_up_is_paid_in_before_it_is_sent() {
        let w = World::new(true);
        let owner = owned("h-race", 35);
        let host = w.host(45);
        paid_in("h-race", SITE_HOST_CYCLES);
        turned_on("h-race", host);
        *w.side.pages.borrow_mut() = Some(vec![of("h-race", host, Some(0))]);
        let before = crate::tenancy::balance(&owner);
        w.refuse.set(true);
        w.tick().unwrap_err();
        assert_eq!((crate::tenancy::balance(&owner), get("h-race").unwrap().paid), (before, SITE_HOST_CYCLES));
        w.refuse.set(false);
        *w.during.borrow_mut() = Some(Box::new(|| {
            turned_off("h-race");
            assert_eq!(returned("h-race", 10 * T), SITE_HOST_CYCLES + SITE_HOST_TOP_UP);
        }));
        assert_eq!(w.tick(), Ok(1));
        assert_eq!(crate::tenancy::balance(&owner), before + SITE_HOST_CYCLES, "charged the top-up, credited all that was paid in");
        assert_eq!(get("h-race").unwrap().paid, 0, "and nothing is owed on a host that is gone");
    }

    /// A host is topped up at most `TOP_UPS_PER_DAY` a day, however often
    /// the git side calls it empty, and again the day after.
    #[test]
    fn a_host_is_topped_up_so_often_a_day() {
        let w = World::new(true);
        let owner = owned("h-day", 33);
        let host = w.host(42);
        turned_on("h-day", host);
        *w.side.pages.borrow_mut() = Some(vec![of("h-day", host, Some(0))]);
        let before = crate::tenancy::balance(&owner);
        assert_eq!(w.tick(), Ok(1));
        for _ in 0..24 {
            let e = w.tick().unwrap_err();
            assert!(e.contains("under the floor again"), "{e}");
        }
        assert_eq!(w.sent.borrow().len(), TOP_UPS_PER_DAY as usize);
        assert_eq!(crate::tenancy::balance(&owner), before - u64::from(TOP_UPS_PER_DAY) * SITE_HOST_TOP_UP);
        crate::clock::set_test_now(1_001 * DAY_NS);
        assert_eq!(w.tick(), Ok(1), "the day after");
        // At the floor nothing is sent, and nothing asked of the IC.
        crate::clock::set_test_now(1_002 * DAY_NS);
        *w.side.pages.borrow_mut() = Some(vec![of("h-day", host, Some(u128::from(SITE_HOST_FLOOR)))]);
        let infos = w.infos.get();
        assert_eq!(w.tick(), Ok(0));
        assert_eq!((w.sent.borrow().len(), w.infos.get()), (2, infos));
    }

    /// No cycle goes to a canister the IC does not show the git canister
    /// alone controlling: one with another controller beside it, one with
    /// another in its place, one that is gone. The owner is not charged.
    #[test]
    fn a_host_someone_else_controls_is_not_topped_up() {
        let w = World::new(true);
        let owner = owned("h-ctl", 34);
        let host = w.host(43);
        turned_on("h-ctl", host);
        *w.side.pages.borrow_mut() = Some(vec![of("h-ctl", host, Some(0))]);
        let before = crate::tenancy::balance(&owner);
        let other = Principal::from_slice(&[9; 10]);
        for controllers in [vec![w.git, other], vec![other], vec![]] {
            w.controllers.borrow_mut().insert(host, controllers);
            let e = w.tick().unwrap_err();
            assert!(e.contains("not controlled by the git canister alone"), "{e}");
        }
        w.controllers.borrow_mut().remove(&host);
        assert!(w.tick().unwrap_err().contains("no such canister"));
        assert!(w.sent.borrow().is_empty());
        assert_eq!(crate::tenancy::balance(&owner), before);
        // A read the git side could not make is no reason to deposit.
        w.host(43);
        *w.side.pages.borrow_mut() = Some(vec![of("h-ctl", host, None)]);
        assert!(w.tick().unwrap_err().contains("did not read"));
        assert!(w.sent.borrow().is_empty(), "and the host is not asked itself");
    }

    /// This canister's own cycles: no top-up when it would be left under
    /// its floor, and at most `OWN_TOP_UPS_PER_TICK` a tick for exempt
    /// repos, whose hosts nobody's balance pays for. A deposit that fails
    /// is refunded, and does not count against the day.
    #[test]
    fn the_authoritys_own_cycles_are_bounded() {
        let w = World::new(true);
        let mut page = Vec::new();
        for i in 0..4u8 {
            let repo = format!("h-own-{i}");
            crate::tenancy::test_repo(&repo);
            assert!(crate::tenancy::is_exempt(&repo));
            let host = w.host(50 + i);
            turned_on(&repo, host);
            page.push(of(&repo, host, Some(0)));
        }
        let owner = owned("h-own-paid", 35);
        let paid_host = w.host(60);
        turned_on("h-own-paid", paid_host);
        page.push(of("h-own-paid", paid_host, Some(0)));
        *w.side.pages.borrow_mut() = Some(page);

        let floor = crate::tenancy::git_canister_floor();
        w.own.set(floor + SITE_HOST_TOP_UP - 1);
        let e = w.tick().unwrap_err();
        assert!(e.contains("under its floor"), "{e}");
        assert!(w.sent.borrow().is_empty());

        w.own.set(100 * T);
        w.refuse.set(true);
        let before = crate::tenancy::balance(&owner);
        assert!(w.tick().unwrap_err().contains("refunded"));
        assert_eq!(crate::tenancy::balance(&owner), before, "a deposit refused is refunded");
        assert_eq!(get("h-own-paid").unwrap().top_ups_that_day, 0);
        w.refuse.set(false);

        let e = w.tick().unwrap_err();
        assert!(e.contains("from this canister's own cycles"), "{e}");
        let exempt = w.sent.borrow().iter().filter(|(c, _)| *c != paid_host).count();
        assert_eq!(exempt, OWN_TOP_UPS_PER_TICK as usize, "of four exempt hosts under the floor");
        assert_eq!(w.sent.borrow().iter().filter(|(c, _)| *c == paid_host).count(), 1, "an owner's balance is not this canister's pocket");
        assert_eq!(get("h-own-0").unwrap().paid, 0, "nobody paid an exempt repo's top-up in");
    }

    /// The hosts are asked about a page at a time, and a tick that does
    /// not reach the end is gone on from by the next. A git side from
    /// before pages is asked for its whole list, once a tick, and only
    /// the recorded hosts in it are read.
    #[test]
    fn the_hosts_are_read_in_pages_across_ticks() {
        let w = World::new(true);
        w.side.honest_pages.set(true);
        let n = SITE_HOST_PAGE * PAGES_PER_TICK + 3;
        let mut all = Vec::new();
        for i in 0..n {
            let repo = format!("h-page-{i:04}");
            crate::tenancy::test_repo(&repo);
            let host = Principal::from_slice(&[(i % 250) as u8, (i / 250) as u8, 3, 3, 3, 3, 3, 3, 3, 3]);
            w.controllers.borrow_mut().insert(host, vec![w.git]);
            turned_on(&repo, host);
            all.push(of(&repo, host, Some(u128::from(SITE_HOST_FLOOR))));
        }
        *w.side.pages.borrow_mut() = Some(all.clone());
        assert_eq!(w.tick(), Ok(0));
        {
            let asked = w.side.asked.borrow();
            assert_eq!(asked.len(), PAGES_PER_TICK);
            assert!(asked.iter().all(|p| p.len() == SITE_HOST_PAGE));
        }
        assert_eq!(w.tick(), Ok(0));
        {
            let asked = w.side.asked.borrow();
            assert_eq!(asked.len(), PAGES_PER_TICK + 1);
            assert_eq!(asked.last().unwrap().len(), 3, "the rest, at the next tick");
            let mut every: Vec<&String> = asked.iter().flatten().collect();
            every.sort();
            every.dedup();
            assert_eq!(every.len(), n, "each host asked about once");
        }
        assert_eq!(w.tick(), Ok(0));
        assert_eq!(w.side.asked.borrow().len(), 2 * PAGES_PER_TICK + 1, "and round again");

        // A git side from before 2026-12-22.
        *w.side.pages.borrow_mut() = None;
        all[0].cycles = Some(0);
        *w.side.list.borrow_mut() = all.clone();
        crate::kv::remove(CURSOR_KEY);
        assert_eq!(w.tick(), Ok(1));
        assert_eq!(w.side.listed.get(), 1, "its whole list, once");
        assert_eq!(*w.sent.borrow(), [(all[0].canister, SITE_HOST_TOP_UP)]);
    }

    /// A git side that does not answer: nothing moves, and it is on record.
    #[test]
    fn a_read_that_fails_is_on_record() {
        struct Silent;
        impl GitSide for Silent {
            fn site_hosts<'a>(&'a self) -> Fut<'a, Reply<Vec<SiteHostOf>>> {
                ready(Err(Failure::Lost("timed out".into())))
            }
            fn site_host_cycles<'a>(&'a self, _: Vec<String>) -> Fut<'a, Reply<Vec<SiteHostOf>>> {
                ready(Err(Failure::Lost("timed out".into())))
            }
            fn set_deploy_configs<'a>(&'a self, _: &'a str, _: u64, _: ic_git_types::git_side::DeployConfigs) -> Fut<'a, Reply<()>> {
                ready(Ok(()))
            }
            fn set_push_policy<'a>(&'a self, _: &'a str, _: u64, _: ic_git_types::git_side::PushPolicy) -> Fut<'a, Reply<()>> {
                ready(Ok(()))
            }
            fn set_cover<'a>(&'a self, _: Principal, _: u64, _: ic_git_types::git_side::Cover) -> Fut<'a, Reply<()>> {
                ready(Ok(()))
            }
            fn set_approved<'a>(&'a self, _: &'a str, _: u64, _: Option<Vec<String>>, _: Option<ic_git_types::git_side::Retry>) -> Fut<'a, Reply<()>> {
                ready(Ok(()))
            }
            fn set_site<'a>(&'a self, _: &'a str, _: String) -> Fut<'a, Reply<Result<(), String>>> {
                ready(Ok(Ok(())))
            }
            fn set_site_domains<'a>(&'a self, _: &'a str, _: Vec<String>, _: Vec<String>) -> Fut<'a, Reply<Result<(), String>>> {
                ready(Ok(Ok(())))
            }
            fn site_domains<'a>(&'a self, _: &'a str) -> Fut<'a, Reply<Option<Vec<String>>>> {
                ready(Ok(None))
            }
            fn check_new_repo<'a>(&'a self, name: &'a str) -> Fut<'a, Reply<Result<String, String>>> {
                ready(Ok(Ok(name.to_string())))
            }
            fn create_repo<'a>(&'a self, _: &'a str) -> Fut<'a, Reply<Result<(), String>>> {
                ready(Ok(Ok(())))
            }
            fn has_commit<'a>(&'a self, _: &'a str, _: &'a ic_git_types::oid::Oid) -> Fut<'a, Reply<bool>> {
                ready(Ok(false))
            }
            fn standings<'a>(&'a self, _: &'a str, _: Vec<String>) -> Fut<'a, Reply<Vec<ic_git_types::git_side::Standing>>> {
                ready(Ok(Vec::new()))
            }
            fn record_artifact<'a>(&'a self, _: &'a str, _: ic_git_types::git_side::RecordKind) -> Fut<'a, Reply<Result<ic_git_types::git_side::Attested, String>>> {
                ready(Ok(Err("none".into())))
            }
            fn release_job<'a>(&'a self, _: &'a str) -> Fut<'a, Reply<Result<ic_git_types::git_side::Release, String>>> {
                ready(Ok(Err("none".into())))
            }
        }
        let w = World::new(true);
        crate::tenancy::test_repo("h-silent");
        turned_on("h-silent", w.host(44));
        crate::to_git::set_test_side(Some(Rc::new(Silent)));
        let e = w.tick().unwrap_err();
        assert!(e.contains("did not say what its site hosts hold"), "{e}");
        assert!(failure().is_some_and(|f| f.error == e));
        assert!(w.sent.borrow().is_empty());
    }

    /// The hosts made before the record was kept are adopted once, from
    /// the git side's list: each for a repo this side knows, that the IC
    /// shows the git canister alone controlling, with nothing paid in.
    /// After that the list adds no host, whatever it names.
    #[test]
    fn hosts_from_before_the_record_are_adopted_once() {
        let w = World::new(false);
        let owner = owned("h-old", 36);
        owned("h-foreign", 37);
        owned("h-later", 38);
        let host = w.host(45);
        let foreign = Principal::from_slice(&[46; 10]);
        w.controllers.borrow_mut().insert(foreign, vec![w.git, Principal::from_slice(&[9; 10])]);
        *w.side.list.borrow_mut() = vec![of("h-old", host, Some(u128::from(T))), of("h-old", w.host(47), Some(u128::from(T))), of("h-foreign", foreign, Some(0)), of("h-unknown", w.host(48), Some(0))];
        let e = w.tick().unwrap_err();
        assert!(e.contains("h-foreign's listed host was not adopted"), "{e}");
        let r = get("h-old").unwrap();
        assert_eq!((r.canister, r.paid, r.adopted), (Some(host), 0, true), "the first one listed, with nothing paid in");
        assert_eq!(get("h-foreign"), None);
        assert_eq!(get("h-unknown"), None, "a repo this side does not know");

        // Adopted, it is topped up as any host on record is, and its
        // top-up is counted as paid in; its creation never is.
        *w.side.pages.borrow_mut() = Some(vec![of("h-old", host, Some(0))]);
        let before = crate::tenancy::balance(&owner);
        assert_eq!(w.tick(), Ok(1));
        assert_eq!(crate::tenancy::balance(&owner), before - SITE_HOST_TOP_UP);
        assert_eq!(get("h-old").unwrap().paid, SITE_HOST_TOP_UP);

        // Once: a later list adds nothing.
        *w.side.list.borrow_mut() = vec![of("h-later", w.host(49), Some(0))];
        *w.side.pages.borrow_mut() = Some(Vec::new());
        assert_eq!(w.tick(), Ok(0));
        assert_eq!(get("h-later"), None);
        assert_eq!(w.side.listed.get(), 1);
    }

    /// Cycles that come back are credited up to what the owner paid in
    /// and has not had back: once, whatever arrives after; nothing for a
    /// repo with no record, and nothing to an owner who paid nothing.
    #[test]
    fn cycles_back_are_credited_up_to_what_was_paid_in() {
        let _w = World::new(true);
        let owner = owned("h-back", 39);
        let before = crate::tenancy::balance(&owner);
        assert_eq!(returned("h-back", 10 * T), 0, "no record, no credit");
        paid_in("h-back", SITE_HOST_CYCLES);
        turned_on("h-back", Principal::from_slice(&[61; 10]));
        turned_off("h-back");
        assert_eq!(returned("h-back", T), T);
        assert_eq!(returned("h-back", 10 * T), SITE_HOST_CYCLES - T, "the rest of what was paid in, and no more");
        assert_eq!(returned("h-back", 10 * T), 0, "nothing twice");
        assert_eq!(crate::tenancy::balance(&owner), before + SITE_HOST_CYCLES);
        assert_eq!(returned("no-such-repo", T), 0);
        crate::tenancy::test_repo("h-back-exempt");
        turned_on("h-back-exempt", Principal::from_slice(&[62; 10]));
        assert_eq!(returned("h-back-exempt", T), 0, "an ownerless repo's host was this canister's to pay for");
    }

    fn change(canister: Option<Principal>, spent: u64, returned: u64) -> Result<SiteHostChange, String> {
        Ok(SiteHostChange { canister, spent, returned })
    }

    /// The audit's high, the turn-off: nothing is credited by what the
    /// git side answers. A repo that never had a host gets nothing for a
    /// `returned` of ten trillion; one whose owner paid a host in is
    /// credited when the cycles arrive (`returned`), up to what was paid,
    /// whatever the turn-off says, and once.
    #[test]
    fn a_turn_off_credits_what_arrives_not_what_is_answered() {
        let w = World::new(true);
        let owner = owned("h-off", 71);
        let before = crate::tenancy::balance(&owner);
        *w.side.change.borrow_mut() = Some(Paid { answer: change(None, 0, 10 * T), kept: 0 });
        assert_eq!(block_on(crate::tenancy::set_site_host("h-off", &owner, false, false)), Ok(None));
        assert_eq!(crate::tenancy::balance(&owner), before, "no host on record: no credit");

        // The owner pays one in.
        let host = w.host(72);
        *w.side.change.borrow_mut() = Some(Paid { answer: change(Some(host), SITE_HOST_CYCLES, 0), kept: SITE_HOST_CYCLES });
        assert_eq!(block_on(crate::tenancy::set_site_host("h-off", &owner, false, true)), Ok(Some(host)));
        assert_eq!(crate::tenancy::balance(&owner), before - SITE_HOST_CYCLES);
        // Off: a trillion arrives while the call is out, and the answer
        // claims ten.
        *w.side.change.borrow_mut() = Some(Paid { answer: change(None, 0, 10 * T), kept: 0 });
        assert_eq!(returned("h-off", T), T);
        assert_eq!(block_on(crate::tenancy::set_site_host("h-off", &owner, false, false)), Ok(None));
        assert_eq!(crate::tenancy::balance(&owner), before - SITE_HOST_CYCLES + T, "what arrived");
        assert_eq!(get("h-off").unwrap().canister, None);
        // Again, its answer lost the first time: nothing more.
        assert_eq!(block_on(crate::tenancy::set_site_host("h-off", &owner, false, false)), Ok(None));
        assert_eq!(crate::tenancy::balance(&owner), before - SITE_HOST_CYCLES + T);
        // What arrives late is credited up to the rest of what was paid.
        assert_eq!(returned("h-off", 10 * T), SITE_HOST_CYCLES - T);
        assert_eq!(crate::tenancy::balance(&owner), before);

        // A git side from before 2026-12-22 sent the cycles with nothing
        // to say whose they were: no turn-off is asked of it.
        *w.side.pages.borrow_mut() = None;
        let asked = w.side.changes.borrow().len();
        let e = block_on(crate::tenancy::set_site_host("h-off", &owner, false, false)).unwrap_err();
        assert!(e.contains("nothing was changed"), "{e}");
        assert_eq!(w.side.changes.borrow().len(), asked);
    }

    /// The turn-on: the owner pays what the IC says the git side kept of
    /// the cycles sent, not the `spent` it answers; a repo with a host on
    /// record is sent nothing; cycles a refused creation sends back are
    /// credited as they arrive, the call still out.
    #[test]
    fn a_turn_on_charges_what_was_kept_and_sends_nothing_twice() {
        let w = World::new(true);
        let owner = owned("h-on", 73);
        let before = crate::tenancy::balance(&owner);
        let host = w.host(74);
        let on = || block_on(crate::tenancy::set_site_host("h-on", &owner, false, true));

        // "Spent nothing", says the answer; the cycles did not come back.
        *w.side.change.borrow_mut() = Some(Paid { answer: change(Some(host), 0, 0), kept: SITE_HOST_CYCLES });
        assert_eq!(on(), Ok(Some(host)));
        assert_eq!(crate::tenancy::balance(&owner), before - SITE_HOST_CYCLES, "no refund on the git side's word");
        let r = get("h-on").unwrap();
        assert_eq!((r.canister, r.paid), (Some(host), SITE_HOST_CYCLES));
        assert_eq!(*w.side.changes.borrow(), [("h-on".to_string(), true, SITE_HOST_CYCLES)]);

        // On again: answered from the record, nothing charged or sent.
        assert_eq!(on(), Ok(Some(host)));
        assert_eq!(w.side.changes.borrow().len(), 1);
        assert_eq!(crate::tenancy::balance(&owner), before - SITE_HOST_CYCLES);

        // A host the git side had already (one from before the record,
        // not adopted yet): it kept nothing, all is refunded, and the
        // host comes on record with nothing paid in.
        let owner2 = owned("h-on-had", 75);
        let before2 = crate::tenancy::balance(&owner2);
        let had = w.host(76);
        *w.side.change.borrow_mut() = Some(Paid { answer: change(Some(had), SITE_HOST_CYCLES, 0), kept: 0 });
        assert_eq!(block_on(crate::tenancy::set_site_host("h-on-had", &owner2, false, true)), Ok(Some(had)));
        assert_eq!(crate::tenancy::balance(&owner2), before2);
        let r = get("h-on-had").unwrap();
        assert_eq!((r.canister, r.paid), (Some(had), 0));

        // A creation the IC refused: the git side kept the cycles sent
        // and hands them back in a call of their own.
        let owner3 = owned("h-on-refused", 77);
        let before3 = crate::tenancy::balance(&owner3);
        *w.side.change.borrow_mut() = Some(Paid { answer: Err("create_canister: out of capacity".into()), kept: SITE_HOST_CYCLES });
        assert!(block_on(crate::tenancy::set_site_host("h-on-refused", &owner3, false, true)).is_err());
        assert_eq!(crate::tenancy::balance(&owner3), before3 - SITE_HOST_CYCLES, "not by the answer");
        assert_eq!(returned("h-on-refused", SITE_HOST_CYCLES), SITE_HOST_CYCLES);
        assert_eq!(crate::tenancy::balance(&owner3), before3, "by what arrived");
        assert_eq!(get("h-on-refused").unwrap().paid, 0);

        // An operator's turn-on is this canister's to pay: nothing is
        // counted as paid in, and a turn-off credits the owner nothing.
        let owner4 = owned("h-on-op", 78);
        let before4 = crate::tenancy::balance(&owner4);
        let op_host = w.host(79);
        *w.side.change.borrow_mut() = Some(Paid { answer: change(Some(op_host), SITE_HOST_CYCLES, 0), kept: SITE_HOST_CYCLES });
        assert_eq!(block_on(crate::tenancy::set_site_host("h-on-op", &Principal::from_slice(&[1; 8]), true, true)), Ok(Some(op_host)));
        assert_eq!(returned("h-on-op", SITE_HOST_CYCLES), 0);
        assert_eq!(crate::tenancy::balance(&owner4), before4);
    }

    /// A copy's bytes are charged at the price of a byte pushed, within
    /// the hour's allowance of push fees; a charge asked again under its
    /// number is taken once; an exempt repo pays nothing; a charge for
    /// more than any step comes to is refused.
    #[test]
    fn a_copy_is_charged_within_the_hours_allowance() {
        let _w = World::new(true);
        let owner = owned("h-copy", 81);
        let p = crate::tenancy::pricing();
        let (before, pool) = (crate::tenancy::balance(&owner), crate::funding::pool());
        let fee = |bytes: u64| p.push_base + p.push_per_byte * bytes;
        const MIB: u64 = 1 << 20;
        assert_eq!(crate::tenancy::charge_copy("h-copy", 1, 16 * MIB), Ok(()));
        assert_eq!(crate::tenancy::balance(&owner), before - fee(16 * MIB));
        assert_eq!(crate::funding::pool(), pool + fee(16 * MIB), "git-side work funds the git canister");
        assert_eq!(crate::tenancy::charge_copy("h-copy", 1, 16 * MIB), Ok(()), "asked again, its answer lost");
        assert_eq!(crate::tenancy::balance(&owner), before - fee(16 * MIB), "charged once");
        assert_eq!(crate::tenancy::charge_copy("h-copy", 2, MIB), Ok(()));
        assert_eq!(crate::tenancy::balance(&owner), before - fee(16 * MIB) - fee(MIB));

        let over = ic_git_types::git_side::MAX_COPY_CHARGE_BYTES + 1;
        assert!(crate::tenancy::charge_copy("h-copy", 3, over).unwrap_err().contains("more than any step"));
        assert!(crate::tenancy::charge_copy("no-such-repo", 1, 1).is_err());

        // The hour's allowance, which pushes spend too: a git side asking
        // for charge after charge takes no more than it.
        let hourly = p.push_fees_per_hour.unwrap();
        let mut taken = fee(16 * MIB) + fee(MIB);
        let mut seq = 3;
        let refused = loop {
            match crate::tenancy::charge_copy("h-copy", seq, 64 * MIB) {
                Ok(()) => taken += fee(64 * MIB),
                Err(e) => break e,
            }
            seq += 1;
            assert!(seq < 100);
        };
        assert!(refused.contains("push_fees_per_hour"), "{refused}");
        assert!(taken <= hourly && taken + fee(64 * MIB) > hourly, "{taken}");
        assert_eq!(crate::tenancy::balance(&owner), before - taken);

        crate::tenancy::test_repo("h-copy-exempt");
        assert_eq!(crate::tenancy::charge_copy("h-copy-exempt", 1, 64 * MIB), Ok(()));
    }
}
