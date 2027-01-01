//! ic-git's own registry records, `ic-git#canister` and `ic-git#git`
//! (docs/GOVERNOR.md): the commit a canister was built from and the module
//! it runs, as its governor states right after installing it. The governor
//! asks once. Until 2026-12 that one ask was the only try (audit, a
//! medium): a tenant's send holding the send lock at that moment, or one
//! outcall the replicas did not agree on (governor proposal 5 of
//! 2026-11-12), left the registry naming the module before until the next
//! install. A record whose publish fails is now kept here and tried again
//! until it lands:
//!
//! - A try that finds the send lock held waits for it, and the record
//!   takes the next turn (`evm::Turn::Reserved`): while it waits no other
//!   send starts, and the lock's release tries it. It waits for the send
//!   in flight, never for every tenant's after it.
//! - A try that fails otherwise before any provider could hold the
//!   transaction (an outcall, the signature, a refusal of the float) is
//!   tried again after `RETRY_BASE_SECS`, doubling up to `RETRY_MAX_SECS`,
//!   until `MAX_TRIES` have failed: about a day.
//! - A try cut short by a trap in a callback after one of its waits
//!   (`Trying`) is a try that failed, tried again as one is, when it had
//!   not reached its send; cut short in its send, it is a record whose
//!   outcome is unknown.
//! - Nothing is kept that no try would change: no chain config or
//!   registry, or a git canister that no longer runs the stated module,
//!   which every try of its record checks first (`provenance::running`),
//!   so a record the git canister's next upgrade left behind is dropped,
//!   never published. Nor a record whose outcome is unknown: a provider may
//!   hold its transaction, and a second try would pay for a second one;
//!   the feed says if it lands.
//!
//! What is kept is heap state: an upgrade of this canister drops it with
//! the module it named, and the governor asks for the new one.
//! `registry_pending_records` lists it.
//!
//! The git canister's record is asked by the git canister itself
//! (`for_git::publish_git_record`), and each send of it is paid by the
//! float and takes the send lock's reserved turn. Until 2026-12 nothing
//! bounded how often (audit 2026-12-05): a git canister not running what
//! it should could ask until the float was spent, and keep a record
//! waiting ahead of every tenant's send. A record names the module the
//! git canister runs, which only its governor's install changes, so its
//! sends are counted per module and held to `GIT_SENDS_PER_MODULE`, each
//! whose broadcast was accepted or may have been (`GitSends`, in META, so
//! an upgrade of this canister keeps it). The sends are counted for the
//! registry they go to, its chain and address, which only an operator
//! changes: a record sent to the registry before is sent to the one named
//! now, counted afresh. The record the registry already names, asked
//! again, is answered with the transaction that recorded it and sends
//! nothing, as the governor's trial upgrade of the module the git canister
//! already runs asks; the registry names it once that transaction's
//! receipt says it succeeded, read at most once an hour
//! (`RECEIPT_READ_SECS`). Until then the record is kept and tried, and
//! nothing is sent, a receipt whose status is neither success nor a revert
//! being read as none yet: a reverted transaction lets it go out again, and so
//! does the operators' `evm_reset_nonce`, the recovery for one dropped
//! from every mempool. Every try is held to it, a waiting one when its
//! turn comes, and one held back is not kept.
//!
//! The site host module's record, `ic-git#site-host` (2026-12), is asked
//! by the git canister after its own, and kept and tried as that one is.
//! Its hash is the git canister's word, so its sends are counted for the
//! module the git canister runs, apart, and held to the same bound. It is
//! bound to the module that asked (read at its first try, while the git
//! canister awaits its answer and so cannot be upgraded), and dropped when
//! a later try finds the git canister running another, as the git
//! canister's own record is. And it follows that record: it goes out only
//! once `ic-git#git` has gone out for the same module. Asked while the
//! git canister's record is kept to be tried again, it waits, and goes
//! out when that one does; asked when neither is, it is dropped.

use crate::evm::{SendError, TxOutcome};
use crate::peer::CanisterInfo;
use crate::provenance::{Record, GIT_CANISTER_KEY};
use ic_git_types::keys::SITE_HOST_KEY;
use candid::{CandidType, Principal};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

/// The wait after the first failed try, doubled after each one after it.
pub const RETRY_BASE_SECS: u64 = 60;
/// The longest wait between two tries.
pub const RETRY_MAX_SECS: u64 = 3_600;
/// Failed tries, the governor's ask included, after which a record is
/// tried no more: about a day of them. The next install asks again.
pub const MAX_TRIES: u32 = 30;

/// Sends of the git canister's record that may go out for one module it
/// runs, each whose broadcast was accepted or may have been: the record,
/// and two corrections of the commit stated with it.
pub const GIT_SENDS_PER_MODULE: u32 = 3;

/// The least time between two reads of the receipt of a send of the git
/// canister's record: each is an outcall this canister pays for, and the
/// git canister may ask as often as it likes.
pub const RECEIPT_READ_SECS: u64 = 3_600;

/// META key of `GitSends` for the git canister's record.
const GIT_SENDS_KEY: &str = "own_records:git_sends";

/// META key of `GitSends` for the site host module's record
/// (`ic-git#site-host`, docs/LARGE_SITES.md, section 1). Its hash is the
/// git canister's word, which it could state anew at each ask: its sends
/// are counted for the module the git canister runs (`canister_info`),
/// which only its governor's install changes, and held to
/// `GIT_SENDS_PER_MODULE` as the git canister's own record is.
const SITE_HOST_SENDS_KEY: &str = "own_records:site_host_sends";

/// How a record's sends are counted: under which META key, for which
/// module, and what a landed send of it wrote (the commit; for the site
/// host record, the commit and the module it names).
struct Counted {
    sends_key: &'static str,
    name: &'static str,
    module: String,
    what: String,
}

impl Counted {
    fn git(record: &Record) -> Counted {
        Counted { sends_key: GIT_SENDS_KEY, name: "the git canister's record", module: hex::encode(record.bundle), what: hex::encode(record.commit) }
    }

    fn site_host(record: &Record, git_module: &[u8]) -> Counted {
        Counted {
            sends_key: SITE_HOST_SENDS_KEY,
            name: "the site host module's record",
            module: hex::encode(git_module),
            what: format!("{}:{}", hex::encode(record.commit), hex::encode(record.bundle)),
        }
    }
}

/// The sends of the git canister's record for the module it last named,
/// to the registry they went to.
#[derive(Serialize, Deserialize)]
struct GitSends {
    module_sha256: String,
    /// Where they went: the chain id and the registry's address, lowercase.
    to: (u64, String),
    sends: u32,
    /// The last send, when its broadcast was accepted. None after a send of
    /// unknown outcome.
    landed: Option<Landed>,
}

/// A send of the git canister's record whose broadcast was accepted: the
/// record the registry names once its receipt says it succeeded.
#[derive(Serialize, Deserialize)]
struct Landed {
    commit: String,
    out: TxOutcome,
    /// Its receipt was read, and the transaction succeeded.
    mined: bool,
    /// When its receipt was last read, in ns; 0 before the first read.
    read_ns: u64,
}

/// Where a registry write goes now: the chain id and the registry's
/// address, lowercase. None without a chain config or a registry.
fn destination() -> Option<(u64, String)> {
    Some((crate::evm::get_config()?.chain_id, crate::evm::get_registry()?.to_ascii_lowercase()))
}

/// The sends counted under `key` for `module`, to `to`.
fn sends_of(key: &str, module: &str, to: &(u64, String)) -> Option<GitSends> {
    crate::kv::get_json::<GitSends>(key).filter(|s| s.module_sha256 == module && s.to == *to)
}

/// What the bound says of a try of the git canister's record.
enum Bound {
    Open,
    /// The registry names it already, written by this transaction.
    Recorded(TxOutcome),
    /// This transaction sent it, and its receipt is to be read before it is
    /// taken for the record.
    Unread(TxOutcome),
    /// This transaction sent it, and its receipt was not found, or did not
    /// say whether it succeeded, when last read, less than
    /// `RECEIPT_READ_SECS` ago.
    Unseen(String),
    Spent(String),
}

fn git_bound(c: &Counted) -> Bound {
    let (module, name) = (&c.module, c.name);
    let Some(s) = destination().and_then(|to| sends_of(c.sends_key, module, &to)) else {
        return Bound::Open;
    };
    if let Some(l) = s.landed.as_ref().filter(|l| l.commit == c.what) {
        if l.mined {
            return Bound::Recorded(l.out.clone());
        }
        let since = crate::clock::now_ns().saturating_sub(l.read_ns) / 1_000_000_000;
        if l.read_ns == 0 || since >= RECEIPT_READ_SECS {
            return Bound::Unread(l.out.clone());
        }
        return Bound::Unseen(format!(
            "{name} went out in transaction {}, whose receipt was not found, or did not say whether it succeeded, {since} s ago: it may still \
             be pending, and nothing is sent again until it is known not to land. Its receipt is read at most once an hour; \
             if the transaction was dropped, the operators' evm_reset_nonce lets the record go out again",
            l.out.tx_hash
        ));
    }
    if s.sends >= GIT_SENDS_PER_MODULE {
        return Bound::Spent(format!(
            "{name} has gone out {} times for module {module} of the git canister, the most one module may send: \
             nothing sent. The registry names {}; the git canister's next install records it again",
            s.sends,
            match &s.landed {
                Some(l) if l.mined => format!("commit {} (tx {})", l.commit, l.out.tx_hash),
                Some(l) => format!("commit {} (tx {}) if that landed", l.commit, l.out.tx_hash),
                None => "what the last of them wrote, if it landed".to_string(),
            },
        ));
    }
    Bound::Open
}

/// Count a send of the git canister's record to `to` that went out or may
/// have: `landed` is its outcome when its broadcast was accepted.
fn note_git_send(c: &Counted, to: (u64, String), landed: Option<&TxOutcome>) {
    let mut s = sends_of(c.sends_key, &c.module, &to).unwrap_or(GitSends { module_sha256: c.module.clone(), to, sends: 0, landed: None });
    s.sends = s.sends.saturating_add(1);
    s.landed = landed.map(|o| Landed { commit: c.what.clone(), out: o.clone(), mined: false, read_ns: 0 });
    crate::kv::set_json(c.sends_key, &s);
}

/// Change the last send of the git canister's record, if it is still
/// `tx_hash`.
fn with_landed(tx_hash: &str, f: impl FnOnce(&mut Option<Landed>)) {
    for key in [GIT_SENDS_KEY, SITE_HOST_SENDS_KEY] {
        if let Some(mut s) = crate::kv::get_json::<GitSends>(key) {
            if s.landed.as_ref().is_some_and(|l| l.out.tx_hash == tx_hash) {
                f(&mut s.landed);
                crate::kv::set_json(key, &s);
                return;
            }
        }
    }
}

/// The operators reset the nonce (`evm_reset_nonce`): a transaction was
/// accepted and then dropped from every mempool. A send of the git
/// canister's record whose receipt was never found is no longer taken for
/// one that may land: the next try sends the record again, as one of the
/// module's sends.
pub fn nonce_reset() {
    for key in [GIT_SENDS_KEY, SITE_HOST_SENDS_KEY] {
        if let Some(mut s) = crate::kv::get_json::<GitSends>(key) {
            if s.landed.as_ref().is_some_and(|l| !l.mined) {
                s.landed = None;
                crate::kv::set_json(key, &s);
            }
        }
    }
}

/// Where an answer points for what is kept.
const LISTED: &str = "registry_pending_records";

/// A record that has not landed, as `registry_pending_records` lists it.
#[derive(CandidType, Clone, Debug, PartialEq)]
pub struct PendingRecord {
    pub key: String,
    pub commit: String,
    pub module_sha256: String,
    /// Tries that failed, the governor's ask included.
    pub failed_tries: u32,
    pub last_error: String,
    /// It waits for the send in flight, and goes before any other.
    pub waiting_for_lock: bool,
    /// `MAX_TRIES` failed, and it is tried no more.
    pub given_up: bool,
}

struct Pending {
    record: Record,
    /// Which ask it is: a try of an earlier ask under the same key leaves
    /// it be.
    ask: u64,
    /// The site host module's record: the module of the git canister
    /// that asked (hex), read at its first try.
    git_module: Option<String>,
    /// The site host module's record: it waits for the git canister's own
    /// record, kept to be tried again, and is tried when that goes out.
    after_git: bool,
    failed: u32,
    last_error: String,
    waiting: bool,
    /// A try of it is under way, so a timer that fires meanwhile does not
    /// start a second.
    trying: bool,
}

thread_local! {
    static PENDING: RefCell<BTreeMap<String, Pending>> = const { RefCell::new(BTreeMap::new()) };
    static ASKS: Cell<u64> = const { Cell::new(0) };
}

/// What became of a try.
#[derive(Debug, PartialEq)]
enum Tried {
    Published(TxOutcome),
    /// It waits for the send in flight.
    Waiting,
    /// It failed, and is tried again in this many seconds, or no more.
    Kept { error: String, retry_in: Option<u64> },
    /// It is not kept: no try would change it, it was replaced, or a try
    /// of it is under way.
    Dropped(String),
}

/// The governor's ask, through the target's `registry_publish_canister`
/// (the git canister's through `publish_git_record`): publish `record`
/// now, or keep it and say when it is tried again. It replaces whatever
/// was kept under its key. `info` reads the git canister's module for the
/// git canister's record.
pub async fn ask(
    record: Record,
    info: impl AsyncFn(Principal) -> Result<CanisterInfo, String>,
) -> Result<TxOutcome, String> {
    ask_with(record, &publish, &info).await
}

async fn publish(record: Record) -> Result<TxOutcome, SendError> {
    crate::provenance::publish_own(&record).await
}

async fn ask_with(
    record: Record,
    publish: &impl AsyncFn(Record) -> Result<TxOutcome, SendError>,
    info: &impl AsyncFn(Principal) -> Result<CanisterInfo, String>,
) -> Result<TxOutcome, String> {
    let key = record.key.clone();
    let ask = ASKS.with(|a| {
        a.set(a.get() + 1);
        a.get()
    });
    let kept = Pending {
        record,
        ask,
        git_module: None,
        after_git: false,
        failed: 0,
        last_error: String::new(),
        waiting: false,
        trying: false,
    };
    PENDING.with(|p| p.borrow_mut().insert(key.clone(), kept));
    match attempt(&key, ask, publish, info).await {
        Tried::Published(out) => Ok(out),
        Tried::Waiting => Err(format!(
            "another EVM transaction is in flight; this record goes out when it ends, before any other ({LISTED})"
        )),
        Tried::Kept { error, retry_in: Some(secs) } => Err(format!("{error}; tried again in {secs} s until it lands ({LISTED})")),
        Tried::Kept { error, retry_in: None } | Tried::Dropped(error) => Err(error),
    }
}

/// One try of ask `ask` under `key`.
async fn attempt(
    key: &str,
    ask: u64,
    publish: &impl AsyncFn(Record) -> Result<TxOutcome, SendError>,
    info: &impl AsyncFn(Principal) -> Result<CanisterInfo, String>,
) -> Tried {
    let Some(record) = start(key, ask) else {
        return Tried::Dropped("replaced, landed, or being tried".into());
    };
    let mut trying = Trying { key, ask, sending: None };
    // The git canister's records are counted: its own, checked against the
    // module it runs, and the site host module's, counted for that module.
    let mut counted = None;
    if key == GIT_CANISTER_KEY || key == SITE_HOST_KEY {
        let Some(git) = crate::peer::GIT.get() else {
            return dropped(key, ask, "no git canister is named".into());
        };
        match info(git).await {
            Err(e) => return failed(key, ask, e),
            Ok(i) if key == GIT_CANISTER_KEY => {
                if let Err(e) = crate::provenance::running(&record, i.module_hash.as_deref()) {
                    return dropped(key, ask, e);
                }
                counted = Some(Counted::git(&record));
            }
            Ok(i) => match i.module_hash.as_deref() {
                None => return dropped(key, ask, "the git canister runs no code; nothing to attest".into()),
                Some(m) => {
                    // The module that asked, bound at the first try.
                    let runs = hex::encode(m);
                    let mut asked = None;
                    with(key, ask, |p| asked = Some(p.git_module.get_or_insert_with(|| runs.clone()).clone()));
                    let Some(asked) = asked else {
                        return Tried::Dropped("replaced while the git canister's module was read".into());
                    };
                    if asked != runs {
                        return dropped(
                            key,
                            ask,
                            format!(
                                "the git canister runs module {runs}, not {asked}, which asked for this record: \
                                 nothing sent; its next install asks again"
                            ),
                        );
                    }
                    match git_record_of(&runs) {
                        GitRecord::Out => {}
                        GitRecord::Kept => {
                            with(key, ask, |p| {
                                p.after_git = true;
                                p.trying = false;
                                p.last_error = WAITS_FOR_GIT.into();
                            });
                            return Tried::Kept { error: format!("{WAITS_FOR_GIT} ({LISTED})"), retry_in: None };
                        }
                        GitRecord::None => {
                            return dropped(
                                key,
                                ask,
                                format!(
                                    "the git canister's own record, ic-git#git, has not gone out for module {runs}, \
                                     nor is it kept to be: nothing sent; its next install asks for both"
                                ),
                            )
                        }
                    }
                    counted = Some(Counted::site_host(&record, m));
                }
            },
        }
        if !current(key, ask) {
            return Tried::Dropped("replaced while the git canister's module was read".into());
        }
    }
    if let Some(c) = counted.as_ref() {
        // A send not yet known to have landed has its receipt read first:
        // landed, it is the record; reverted, the record may go out again.
        let bound = loop {
            match git_bound(c) {
                Bound::Unread(out) => {
                    // Before the read: a try meanwhile does not read again.
                    with_landed(&out.tx_hash, |l| {
                        if let Some(l) = l {
                            l.read_ns = crate::clock::now_ns().max(1);
                        }
                    });
                    let read = receipt_status(out.tx_hash.clone()).await;
                    if !current(key, ask) {
                        return Tried::Dropped("replaced while a receipt was read".into());
                    }
                    match read {
                        Ok(Some(status)) if status == crate::evm::RECEIPT_REVERTED => with_landed(&out.tx_hash, |l| *l = None),
                        Ok(Some(status)) if status == crate::evm::RECEIPT_SUCCESS => with_landed(&out.tx_hash, |l| {
                            if let Some(l) = l {
                                l.mined = true;
                            }
                        }),
                        // No receipt yet, or one that does not say whether
                        // the transaction succeeded (`RECEIPT_UNKNOWN`, or
                        // any status this code does not know): neither the
                        // record nor a revert. It is kept, nothing is sent,
                        // and its receipt is read again in an hour. Until
                        // 2026-12 every status but "reverted" was taken for
                        // success (audit 2026-12-21, a low).
                        Ok(Some(_)) | Ok(None) => {}
                        Err(e) => return failed(key, ask, format!("the receipt of transaction {} could not be read: {e}", out.tx_hash)),
                    }
                }
                b => break b,
            }
        };
        match bound {
            Bound::Open => {}
            Bound::Recorded(out) => {
                PENDING.with(|p| p.borrow_mut().remove(key));
                went_out(key);
                return Tried::Published(out);
            }
            Bound::Unseen(e) => return failed(key, ask, e),
            Bound::Spent(e) => return dropped(key, ask, e),
            Bound::Unread(_) => unreachable!("read above"),
        }
    }
    if let Err(e) = crate::evm::require_publish_target() {
        return dropped(key, ask, e);
    }
    // From here to the lock in send_tx nothing awaits, so no other send
    // can start between the check and the take.
    if crate::evm::send_in_flight() {
        with(key, ask, |p| {
            p.waiting = true;
            p.trying = false;
        });
        return Tried::Waiting;
    }
    with(key, ask, |p| p.waiting = false);
    // Where the send goes, as it starts: the git canister's record is
    // counted for that registry.
    let git = counted.and_then(|c| Some((c, destination()?)));
    // Set before the wait, so a try cut short during it knows it by this.
    trying.sending = Some(git);
    let sent = publish(record.clone()).await;
    let git = trying.sending.take().flatten();
    match sent {
        Ok(out) => {
            if let Some((c, to)) = git {
                note_git_send(&c, to, Some(&out));
            }
            if current(key, ask) {
                PENDING.with(|p| p.borrow_mut().remove(key));
            }
            went_out(key);
            Tried::Published(out)
        }
        Err(e) if e.maybe_sent => {
            if let Some((c, to)) = git {
                note_git_send(&c, to, None);
            }
            dropped(key, ask, e.message)
        }
        Err(e) => failed(key, ask, e.message),
    }
}

/// A try under way, from `start` to its end: what ends a try that is
/// cut short. Every way out of `attempt` leaves the record not being
/// tried, or not kept. But a trap in a callback after one of its waits
/// rolls back that callback alone, and `trying`, set before the wait,
/// stayed set: no timer started another try, and the record was kept and
/// never tried again, until the next install's ask (audit 2026-12, a
/// low). The IC then runs the call's cleanup, where ic-cdk drops the
/// future and this with it, as it drops the send lock.
struct Trying<'a> {
    key: &'a str,
    ask: u64,
    /// Set while the send is awaited: what it is counted by, for one of
    /// the git canister's records.
    sending: Option<Option<(Counted, (u64, String))>>,
}

/// What the list says of a try cut short before its send.
const CUT_SHORT: &str = "a try of it ended before its answer was handled (a trap after a wait)";

impl Drop for Trying<'_> {
    fn drop(&mut self) {
        let cut_short = PENDING.with(|p| p.borrow().get(self.key).is_some_and(|r| r.ask == self.ask && r.trying));
        if !cut_short {
            return;
        }
        match self.sending.take() {
            // Before the send: a try that failed, tried again after the
            // wait.
            None => {
                failed(self.key, self.ask, CUT_SHORT.into());
            }
            // During it: a provider may hold the transaction, so it is a
            // send of unknown outcome, counted as one and not kept.
            Some(git) => {
                if let Some((c, to)) = git {
                    note_git_send(&c, to, None);
                }
                dropped(self.key, self.ask, String::new());
            }
        }
    }
}

/// What the site host module's record waits for, when it does.
const WAITS_FOR_GIT: &str = "it waits for the git canister's own record, ic-git#git, kept to be tried again, and goes out after it";

/// Where the git canister's own record stands for one module it runs.
enum GitRecord {
    /// A send of it was accepted, to the registry named now.
    Out,
    /// It is kept to be tried again.
    Kept,
    None,
}

fn git_record_of(module: &str) -> GitRecord {
    if destination().and_then(|to| sends_of(GIT_SENDS_KEY, module, &to)).is_some_and(|s| s.landed.is_some()) {
        return GitRecord::Out;
    }
    let kept = PENDING.with(|p| {
        p.borrow().get(GIT_CANISTER_KEY).is_some_and(|r| r.failed < MAX_TRIES && hex::encode(r.record.bundle) == module)
    });
    if kept {
        GitRecord::Kept
    } else {
        GitRecord::None
    }
}

/// A record went out: when it is the git canister's own, the site host
/// module's record that waits for it is tried now.
fn went_out(key: &str) {
    if key != GIT_CANISTER_KEY {
        return;
    }
    let next = PENDING.with(|p| p.borrow().get(SITE_HOST_KEY).filter(|r| r.after_git && !r.trying).map(|r| r.ask));
    if let Some(ask) = next {
        arm(SITE_HOST_KEY, ask, 0);
    }
}

/// Take ask `ask` under `key` for a try: its record, unless it was
/// replaced, landed, was given up, or is being tried.
fn start(key: &str, ask: u64) -> Option<Record> {
    PENDING.with(|p| {
        let mut p = p.borrow_mut();
        let r = p.get_mut(key).filter(|r| r.ask == ask && !r.trying && r.failed < MAX_TRIES)?;
        r.trying = true;
        r.after_git = false;
        Some(r.record.clone())
    })
}

fn current(key: &str, ask: u64) -> bool {
    PENDING.with(|p| p.borrow().get(key).is_some_and(|r| r.ask == ask))
}

fn with(key: &str, ask: u64, f: impl FnOnce(&mut Pending)) {
    PENDING.with(|p| {
        if let Some(r) = p.borrow_mut().get_mut(key).filter(|r| r.ask == ask) {
            f(r);
        }
    });
}

fn dropped(key: &str, ask: u64, error: String) -> Tried {
    if current(key, ask) {
        PENDING.with(|p| p.borrow_mut().remove(key));
    }
    Tried::Dropped(error)
}

/// A try failed before any provider could hold the transaction: keep the
/// record, and try again after the wait, unless `MAX_TRIES` have failed.
fn failed(key: &str, ask: u64, error: String) -> Tried {
    if !current(key, ask) {
        return Tried::Dropped(error);
    }
    let mut tries = 0;
    with(key, ask, |p| {
        p.failed += 1;
        p.last_error = error.clone();
        p.waiting = false;
        p.trying = false;
        tries = p.failed;
    });
    if tries >= MAX_TRIES {
        return Tried::Kept { error: format!("{error}; {tries} tries failed, and it is tried no more"), retry_in: None };
    }
    let secs = (RETRY_BASE_SECS << (tries - 1).min(16)).min(RETRY_MAX_SECS);
    arm(key, ask, secs);
    Tried::Kept { error, retry_in: Some(secs) }
}

/// Does a record wait for the send lock? `evm::SendLock` turns any other
/// send away while one does.
pub fn waiting() -> bool {
    PENDING.with(|p| p.borrow().values().any(|r| r.waiting))
}

/// The send lock was released: the first record that waits for it is
/// tried now. Its send's own release tries the next.
pub fn lock_released() {
    let next = PENDING.with(|p| p.borrow().iter().find(|(_, r)| r.waiting).map(|(k, r)| (k.clone(), r.ask)));
    if let Some((key, ask)) = next {
        arm(&key, ask, 0);
    }
}

/// What is kept, for `registry_pending_records`.
pub fn pending() -> Vec<PendingRecord> {
    PENDING.with(|p| {
        p.borrow()
            .iter()
            .map(|(key, r)| PendingRecord {
                key: key.clone(),
                commit: hex::encode(r.record.commit),
                module_sha256: hex::encode(r.record.bundle),
                failed_tries: r.failed,
                last_error: r.last_error.clone(),
                waiting_for_lock: r.waiting,
                given_up: r.failed >= MAX_TRIES,
            })
            .collect()
    })
}

#[cfg(not(any(test, feature = "testing")))]
fn arm(key: &str, ask: u64, secs: u64) {
    let key = key.to_string();
    ic_cdk_timers::set_timer(std::time::Duration::from_secs(secs), async move {
        attempt(&key, ask, &publish, &crate::peer::canister_info).await;
    });
}

#[cfg(any(test, feature = "testing"))]
thread_local! {
    /// The tries armed, as (key, ask, seconds): a timer cannot fire
    /// outside a canister, so tests run the tries themselves.
    static ARMED: RefCell<Vec<(String, u64, u64)>> = const { RefCell::new(Vec::new()) };
}

#[cfg(any(test, feature = "testing"))]
fn arm(key: &str, ask: u64, secs: u64) {
    ARMED.with(|a| a.borrow_mut().push((key.to_string(), ask, secs)));
}

/// The status of a transaction's receipt (`evm::RECEIPT_SUCCESS`,
/// `RECEIPT_REVERTED` or `RECEIPT_UNKNOWN`), or None while none is found:
/// one read under consensus, paid by this canister.
#[cfg(not(test))]
async fn receipt_status(tx_hash: String) -> Result<Option<String>, String> {
    crate::evm::receipt(tx_hash).await.map(|r| r.map(|s| s.status))
}

#[cfg(test)]
thread_local! {
    /// The receipts tests give, by transaction hash; a hash not given has
    /// none yet. And how many reads were made.
    static RECEIPTS: RefCell<BTreeMap<String, Result<Option<String>, String>>> = const { RefCell::new(BTreeMap::new()) };
    static RECEIPT_READS: Cell<u32> = const { Cell::new(0) };
}

#[cfg(test)]
async fn receipt_status(tx_hash: String) -> Result<Option<String>, String> {
    RECEIPT_READS.with(|r| r.set(r.get() + 1));
    RECEIPTS.with(|r| r.borrow().get(&tx_hash).cloned()).unwrap_or(Ok(None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evm::{Turn, SIGNER};
    use crate::provenance::{canister_record, git_record, CANISTER_KEY};
    use futures::executor::block_on;

    const COMMIT: &str = "a23ee3157b7837eaa205cdc9f7f5dbadd243b1ce";
    const HASH: &str = "30e76748ddb1487e41ca2718c30aa469c2ffa35f21f4c1936e67509771066d6a";

    fn configured() {
        crate::evm::set_config("aaaaa-aa".into(), "key".into(), 11155111, Vec::new()).unwrap();
        crate::evm::set_registry("0x00000000000000000000000000000000000000aa".into()).unwrap();
    }

    fn armed() -> Vec<(String, u64, u64)> {
        ARMED.with(|a| std::mem::take(&mut *a.borrow_mut()))
    }

    fn tx() -> TxOutcome {
        TxOutcome { tx_hash: "0x01".into(), nonce: 7, from: "0x02".into(), contract_address: None }
    }

    fn refused(message: &str) -> SendError {
        SendError::before(message.into())
    }

    /// The canister's record needs no module read.
    async fn no_info(_: Principal) -> Result<CanisterInfo, String> {
        panic!("only the git canister's record reads a module")
    }

    fn ask_of() -> u64 {
        ASKS.with(|a| a.get())
    }

    fn receipt(tx: &str, status: &str) {
        RECEIPTS.with(|r| r.borrow_mut().insert(tx.to_string(), Ok(Some(status.to_string()))));
    }

    fn receipt_reads() -> u32 {
        RECEIPT_READS.with(|r| r.get())
    }

    /// A try that fails before any provider holds the transaction keeps
    /// the record and tries it again, the waits doubling, until one lands;
    /// the answer to the governor says so, and the list shows it.
    #[test]
    fn a_failed_publish_is_kept_and_tried_again() {
        configured();
        let fail = async |_: Record| -> Result<TxOutcome, SendError> { Err(refused("eth_feeHistory: no consensus")) };
        let e = block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &fail, &no_info)).unwrap_err();
        assert!(e.contains("eth_feeHistory: no consensus; tried again in 60 s until it lands (registry_pending_records)"), "{e}");
        let ask = ask_of();
        assert_eq!(armed(), vec![(CANISTER_KEY.to_string(), ask, 60)]);
        let listed = pending();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            listed[0],
            PendingRecord {
                key: CANISTER_KEY.into(),
                commit: COMMIT.into(),
                module_sha256: HASH.into(),
                failed_tries: 1,
                last_error: "eth_feeHistory: no consensus".into(),
                waiting_for_lock: false,
                given_up: false,
            }
        );

        assert_eq!(
            block_on(attempt(CANISTER_KEY, ask, &fail, &no_info)),
            Tried::Kept { error: "eth_feeHistory: no consensus".into(), retry_in: Some(120) }
        );
        assert_eq!(armed(), vec![(CANISTER_KEY.to_string(), ask, 120)]);

        let sent = std::cell::RefCell::new(Vec::new());
        let land = async |r: Record| -> Result<TxOutcome, SendError> {
            sent.borrow_mut().push(r);
            Ok(tx())
        };
        assert_eq!(block_on(attempt(CANISTER_KEY, ask, &land, &no_info)), Tried::Published(tx()));
        assert_eq!(sent.borrow().clone(), vec![canister_record(COMMIT, HASH).unwrap()]);
        assert_eq!(pending(), vec![], "landed, so no longer kept");
        assert!(armed().is_empty());
        assert!(matches!(block_on(attempt(CANISTER_KEY, ask, &land, &no_info)), Tried::Dropped(_)), "a late timer finds nothing");
        assert_eq!(sent.borrow().len(), 1);
    }

    /// The tries stop after `MAX_TRIES`, about a day: the waits double to
    /// an hour. What gave up stays listed, and holds no turn.
    #[test]
    fn the_tries_stop_after_a_day() {
        configured();
        let fail = async |_: Record| -> Result<TxOutcome, SendError> { Err(refused("down")) };
        block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &fail, &no_info)).unwrap_err();
        let ask = ask_of();
        let mut waits = vec![armed()[0].2];
        for _ in 1..MAX_TRIES {
            block_on(attempt(CANISTER_KEY, ask, &fail, &no_info));
            if let Some((_, _, secs)) = armed().pop() {
                waits.push(secs);
            }
        }
        assert_eq!(waits.len() as u32, MAX_TRIES - 1, "no wait after the last");
        assert_eq!(&waits[..7], &[60, 120, 240, 480, 960, 1920, 3600]);
        assert!(waits[7..].iter().all(|&s| s == RETRY_MAX_SECS));
        let total: u64 = waits.iter().sum();
        assert!((86_400..90_000).contains(&total), "{total} s");
        let listed = pending();
        assert!(listed[0].given_up && listed[0].failed_tries == MAX_TRIES, "{listed:?}");
        assert!(listed[0].last_error.contains("down"));
        assert!(matches!(block_on(attempt(CANISTER_KEY, ask, &fail, &no_info)), Tried::Dropped(_)));
        assert!(!waiting());
    }

    /// A try that finds a send in flight waits for it, and the record goes
    /// next: no other send takes the lock while it waits, the lock's
    /// release tries it, and its own send takes the reserved turn.
    #[test]
    fn a_record_waits_for_the_send_in_flight_and_goes_first() {
        configured();
        let tenant = SIGNER.lock(Turn::Next).expect("a tenant's send");
        let land = async |_: Record| -> Result<TxOutcome, SendError> {
            let _own = SIGNER.lock(Turn::Reserved).map_err(SendError::before)?;
            Ok(tx())
        };
        let e = block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &land, &no_info)).unwrap_err();
        assert!(e.contains("another EVM transaction is in flight; this record goes out when it ends"), "{e}");
        let ask = ask_of();
        assert!(waiting() && pending()[0].waiting_for_lock);
        assert_eq!(pending()[0].failed_tries, 0, "a wait is not a failed try");
        assert!(armed().is_empty(), "the release tries it, no timer");

        drop(tenant);
        assert_eq!(armed(), vec![(CANISTER_KEY.to_string(), ask, 0)], "tried as soon as the lock is free");
        let e = SIGNER.lock(Turn::Next).err().expect("another tenant's send must wait");
        assert!(e.contains("ic-git's own registry record goes out first"), "{e}");

        assert_eq!(block_on(attempt(CANISTER_KEY, ask, &land, &no_info)), Tried::Published(tx()));
        assert!(!waiting() && pending().is_empty());
        assert!(armed().is_empty(), "nothing else waited");
        drop(SIGNER.lock(Turn::Next).expect("tenants' sends go on"));
    }

    /// Two records waiting go one after the other: the first one's send
    /// releases the lock to the second.
    #[test]
    fn two_waiting_records_go_one_after_the_other() {
        configured();
        let git = Principal::from_slice(&[6; 8]);
        crate::peer::GIT.set(git);
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(hex::decode(HASH).unwrap()) })
        };
        let land = async |_: Record| -> Result<TxOutcome, SendError> {
            let _own = SIGNER.lock(Turn::Reserved).map_err(SendError::before)?;
            Ok(tx())
        };
        let tenant = SIGNER.lock(Turn::Next).unwrap();
        block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &land, &runs)).unwrap_err();
        block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &land, &runs)).unwrap_err();
        assert!(pending().iter().all(|p| p.waiting_for_lock));
        drop(tenant);
        let first = armed();
        assert_eq!(first.len(), 1);
        let (key, ask, _) = first[0].clone();
        assert_eq!(block_on(attempt(&key, ask, &land, &runs)), Tried::Published(tx()));
        let second = armed();
        assert_eq!(second.len(), 1, "the first one's release tries the second");
        assert_ne!(second[0].0, key);
        assert!(waiting(), "and tenants still wait for it");
        let (key, ask, _) = second[0].clone();
        assert_eq!(block_on(attempt(&key, ask, &land, &runs)), Tried::Published(tx()));
        assert!(pending().is_empty() && !waiting());
    }

    /// An outcome that is unknown is not tried again: a provider may hold
    /// the transaction, and a second would pay for a second. Nor is
    /// anything kept that no try would change.
    #[test]
    fn nothing_is_kept_that_a_try_could_not_change_or_would_pay_twice_for() {
        let land = async |_: Record| -> Result<TxOutcome, SendError> { Ok(tx()) };
        let e = block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &land, &no_info)).unwrap_err();
        assert!(e.contains("evm_set_config") || e.contains("EVM config"), "{e}");
        assert!(pending().is_empty() && armed().is_empty());

        configured();
        let unknown = async |_: Record| -> Result<TxOutcome, SendError> {
            Err(SendError { message: "outcome unknown: tx 0x03 may be live".into(), maybe_sent: true, spent: 0, tx: None })
        };
        let e = block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &unknown, &no_info)).unwrap_err();
        assert!(e.contains("outcome unknown") && !e.contains("tried again"), "{e}");
        assert!(pending().is_empty() && armed().is_empty());
    }

    /// The git canister's record names the module the IC holds for it at
    /// every try: once its next upgrade has replaced that module, the
    /// record is dropped, never published. A failed read of it is a failed
    /// try like any other.
    #[test]
    fn the_git_record_is_dropped_once_the_git_canister_runs_another_module() {
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        let module: RefCell<Result<Option<Vec<u8>>, String>> = RefCell::new(Ok(Some(hex::decode(HASH).unwrap())));
        let info = async |_: Principal| -> Result<CanisterInfo, String> {
            module.borrow().clone().map(|module_hash| CanisterInfo { controllers: vec![], module_hash })
        };
        let sent = Cell::new(0);
        let fail = async |_: Record| -> Result<TxOutcome, SendError> {
            sent.set(sent.get() + 1);
            Err(refused("eth_getTransactionCount: no consensus"))
        };
        let e = block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &fail, &info)).unwrap_err();
        assert!(e.contains("tried again in 60 s"), "{e}");
        let ask = ask_of();

        *module.borrow_mut() = Err("canister_info: a transient error".into());
        assert!(matches!(block_on(attempt(GIT_CANISTER_KEY, ask, &fail, &info)), Tried::Kept { retry_in: Some(120), .. }));
        assert_eq!(sent.get(), 1, "nothing sent without the module read");

        *module.borrow_mut() = Ok(Some(vec![0xcd; 32]));
        let Tried::Dropped(e) = block_on(attempt(GIT_CANISTER_KEY, ask, &fail, &info)) else {
            panic!("a record of a module the git canister no longer runs is not kept");
        };
        assert!(e.contains("runs module cdcd"), "{e}");
        assert_eq!(sent.get(), 1);
        assert!(pending().is_empty());
    }

    /// A git canister that asks for its record again and again pays for
    /// each from the float and takes the send lock's reserved turn each
    /// time (audit 2026-12-05: publish_git_record unbounded). It names the
    /// module it runs, which only its governor's install changes, so its
    /// record is held to `GIT_SENDS_PER_MODULE` sends per module: the
    /// record and two corrections of the commit. The same record asked
    /// again is answered with the transaction that recorded it, and sends
    /// nothing; the next module starts again.
    #[test]
    fn the_git_record_goes_out_a_bounded_number_of_times_per_module() {
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        let module = RefCell::new(hex::decode(HASH).unwrap());
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(module.borrow().clone()) })
        };
        let sent = RefCell::new(Vec::new());
        let land = async |r: Record| -> Result<TxOutcome, SendError> {
            sent.borrow_mut().push(hex::encode(r.commit));
            Ok(TxOutcome { tx_hash: format!("0x{}", sent.borrow().len()), nonce: 7, from: "0x02".into(), contract_address: None })
        };
        let ask = |commit: &str| {
            let hash = hex::encode(&*module.borrow());
            block_on(ask_with(git_record(commit, &hash).unwrap(), &land, &runs))
        };
        for tx in ["0x1", "0x2", "0x3", "0x4"] {
            receipt(tx, crate::evm::RECEIPT_SUCCESS);
        }
        assert_eq!(ask(COMMIT).unwrap().tx_hash, "0x1");
        assert_eq!(ask(COMMIT).unwrap().tx_hash, "0x1", "answered with the transaction that recorded it");
        assert_eq!(sent.borrow().len(), 1, "and nothing sent");

        let other = "b".repeat(40);
        assert_eq!(ask(&other).unwrap().tx_hash, "0x2", "a correction of the commit");
        assert_eq!(ask(COMMIT).unwrap().tx_hash, "0x3", "and another");
        let e = ask(&other).unwrap_err();
        assert!(e.contains("3 times") && e.contains(HASH), "{e}");
        assert_eq!(sent.borrow().len(), GIT_SENDS_PER_MODULE as usize);
        assert!(pending().is_empty() && !waiting(), "a refused ask is not kept, and holds no turn");
        assert_eq!(ask(COMMIT).unwrap().tx_hash, "0x3", "what the registry names is still answered");

        *module.borrow_mut() = vec![0xab; 32];
        assert_eq!(ask(&other).unwrap().tx_hash, "0x4", "the next install records again");
        assert_eq!(sent.borrow().len(), 4);
    }

    /// The site host module's record names a hash the git canister
    /// states, which it could state anew at each ask: its sends are held
    /// to the same bound, counted for the module the git canister runs,
    /// apart from the git canister's own record. The same record asked
    /// again is answered with its transaction; the next install of the git
    /// canister, its own record out, starts again.
    #[test]
    fn the_site_host_record_is_bounded_by_the_module_the_git_canister_runs() {
        use crate::provenance::site_host_record;
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        let module = RefCell::new(hex::decode(HASH).unwrap());
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(module.borrow().clone()) })
        };
        let sent = RefCell::new(Vec::new());
        let land = async |r: Record| -> Result<TxOutcome, SendError> {
            sent.borrow_mut().push(r.key.clone());
            Ok(TxOutcome { tx_hash: format!("0x{}", sent.borrow().len()), nonce: 7, from: "0x02".into(), contract_address: None })
        };
        for tx in ["0x1", "0x2", "0x3", "0x4", "0x5", "0x6"] {
            receipt(tx, crate::evm::RECEIPT_SUCCESS);
        }
        let git = || block_on(ask_with(git_record(COMMIT, &hex::encode(module.borrow().as_slice())).unwrap(), &land, &runs));
        let host = |n: u8| block_on(ask_with(site_host_record(COMMIT, &hex::encode([n; 32])).unwrap(), &land, &runs));
        assert_eq!(git().unwrap().tx_hash, "0x1");
        assert_eq!(host(1).unwrap().tx_hash, "0x2");
        assert_eq!(host(1).unwrap().tx_hash, "0x2", "answered with the transaction that recorded it");
        assert_eq!(host(2).unwrap().tx_hash, "0x3", "another hash is a send");
        assert_eq!(host(3).unwrap().tx_hash, "0x4");
        let e = host(4).unwrap_err();
        assert!(e.contains("3 times") && e.contains(HASH) && e.contains("site host"), "{e}");
        assert_eq!(sent.borrow().len(), 1 + GIT_SENDS_PER_MODULE as usize, "the git canister's own record counted apart");
        *module.borrow_mut() = vec![0xab; 32];
        assert_eq!(git().unwrap().tx_hash, "0x5");
        assert_eq!(host(4).unwrap().tx_hash, "0x6", "the next install records again");
        assert_eq!(*sent.borrow(), ["ic-git#git", "ic-git#site-host", "ic-git#site-host", "ic-git#site-host", "ic-git#git", "ic-git#site-host"]);
    }

    /// The site host module's record follows the git canister's own: asked
    /// while that one is kept to be tried again, it waits, and goes out
    /// when that one does; asked when that one is neither out nor kept for
    /// the module the git canister runs, it is dropped and nothing is sent.
    #[test]
    fn the_site_host_record_follows_the_git_canisters_own() {
        use crate::provenance::site_host_record;
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        let module = RefCell::new(hex::decode(HASH).unwrap());
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(module.borrow().clone()) })
        };
        let sent = RefCell::new(Vec::new());
        let land = async |r: Record| -> Result<TxOutcome, SendError> {
            sent.borrow_mut().push(r.key.clone());
            Ok(TxOutcome { tx_hash: format!("0x{}", sent.borrow().len()), nonce: 7, from: "0x02".into(), contract_address: None })
        };
        let fail = async |_: Record| -> Result<TxOutcome, SendError> { Err(refused("eth_feeHistory: no consensus")) };

        let e = block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &fail, &runs)).unwrap_err();
        assert!(e.contains("tried again in 60 s"), "{e}");
        let git_ask = ask_of();
        assert_eq!(armed(), vec![(GIT_CANISTER_KEY.to_string(), git_ask, 60)]);
        let e = block_on(ask_with(site_host_record(COMMIT, &hex::encode([1; 32])).unwrap(), &land, &runs)).unwrap_err();
        assert!(e.contains("waits for the git canister's own record"), "{e}");
        let host_ask = ask_of();
        assert!(armed().is_empty(), "it waits for the git record, on no timer of its own");
        assert!(sent.borrow().is_empty());
        let listed = pending();
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().any(|r| r.key == SITE_HOST_KEY && r.last_error == WAITS_FOR_GIT && r.failed_tries == 0), "{listed:?}");

        // The git record goes out: the site host record is tried at once.
        assert_eq!(block_on(attempt(GIT_CANISTER_KEY, git_ask, &land, &runs)), Tried::Published(TxOutcome { tx_hash: "0x1".into(), nonce: 7, from: "0x02".into(), contract_address: None }));
        assert_eq!(armed(), vec![(SITE_HOST_KEY.to_string(), host_ask, 0)]);
        assert!(matches!(block_on(attempt(SITE_HOST_KEY, host_ask, &land, &runs)), Tried::Published(_)));
        assert_eq!(*sent.borrow(), ["ic-git#git", "ic-git#site-host"]);
        assert!(pending().is_empty());

        // Another module, whose own record has not gone out: nothing sent.
        *module.borrow_mut() = vec![0xcd; 32];
        let e = block_on(ask_with(site_host_record(COMMIT, &hex::encode([2; 32])).unwrap(), &land, &runs)).unwrap_err();
        assert!(e.contains("has not gone out for module cdcd"), "{e}");
        assert_eq!(sent.borrow().len(), 2);
        assert!(pending().is_empty() && armed().is_empty());
    }

    /// A kept site host record is bound to the module of the git canister
    /// that asked for it: a try after an install of another is dropped,
    /// as the git canister's own record is, and nothing is sent. The new
    /// module's install asks for its own.
    #[test]
    fn a_kept_site_host_record_is_dropped_once_the_git_canister_runs_another_module() {
        use crate::provenance::site_host_record;
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        let module = RefCell::new(hex::decode(HASH).unwrap());
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(module.borrow().clone()) })
        };
        let sent = RefCell::new(Vec::new());
        let land = async |r: Record| -> Result<TxOutcome, SendError> {
            sent.borrow_mut().push(r.key.clone());
            Ok(TxOutcome { tx_hash: format!("0x{}", sent.borrow().len()), nonce: 7, from: "0x02".into(), contract_address: None })
        };
        let fail = async |_: Record| -> Result<TxOutcome, SendError> { Err(refused("eth_feeHistory: no consensus")) };
        block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &land, &runs)).unwrap();
        let e = block_on(ask_with(site_host_record(COMMIT, &hex::encode([1; 32])).unwrap(), &fail, &runs)).unwrap_err();
        assert!(e.contains("tried again in 60 s"), "{e}");
        let ask = ask_of();
        assert_eq!(armed(), vec![(SITE_HOST_KEY.to_string(), ask, 60)]);

        *module.borrow_mut() = vec![0xab; 32];
        let Tried::Dropped(e) = block_on(attempt(SITE_HOST_KEY, ask, &land, &runs)) else {
            panic!("a record asked by a module the git canister no longer runs is not kept");
        };
        assert!(e.contains(&format!("not {HASH}, which asked")), "{e}");
        assert_eq!(*sent.borrow(), ["ic-git#git"]);
        assert!(pending().is_empty());
    }

    /// A send of unknown outcome counts toward the bound: a provider may
    /// hold it, and the float pays for it if it lands. Nor is it answered
    /// as the record: it may never land.
    #[test]
    fn a_git_record_of_unknown_outcome_counts_toward_the_bound() {
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(hex::decode(HASH).unwrap()) })
        };
        let sent = Cell::new(0);
        let unknown = async |_: Record| -> Result<TxOutcome, SendError> {
            sent.set(sent.get() + 1);
            Err(SendError { message: "outcome unknown: tx 0x03 may be live".into(), maybe_sent: true, spent: 0, tx: None })
        };
        for _ in 0..GIT_SENDS_PER_MODULE {
            let e = block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &unknown, &runs)).unwrap_err();
            assert!(e.contains("outcome unknown"), "{e}");
        }
        let e = block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &unknown, &runs)).unwrap_err();
        assert!(e.contains("3 times"), "{e}");
        assert_eq!(sent.get(), GIT_SENDS_PER_MODULE);
    }

    /// A try that never comes back from a wait: what a trap in the
    /// callback after it leaves, once the IC has dropped the call.
    fn cut_short<T>(try_of: impl std::future::Future<Output = T>) {
        let mut try_of = Box::pin(try_of);
        let mut cx = std::task::Context::from_waker(futures::task::noop_waker_ref());
        assert!(try_of.as_mut().poll(&mut cx).is_pending(), "it waits");
        drop(try_of);
    }

    /// A try cut short by a trap after a wait does not leave its record
    /// taken for good. Before the send, it is a try that failed: the
    /// record is kept, and tried again after the wait. During the send, a
    /// provider may hold the transaction: the record is not kept, and one
    /// of the git canister's is counted as a send that may have gone out.
    #[test]
    fn a_try_cut_short_is_not_being_tried_for_good() {
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(hex::decode(HASH).unwrap()) })
        };
        let never_info = async |_: Principal| -> Result<CanisterInfo, String> { std::future::pending().await };
        let never_sent = async |_: Record| -> Result<TxOutcome, SendError> { std::future::pending().await };
        let land = async |_: Record| -> Result<TxOutcome, SendError> { Ok(tx()) };

        // While the git canister's module is read.
        cut_short(ask_with(git_record(COMMIT, HASH).unwrap(), &land, &never_info));
        let ask = ask_of();
        let listed = pending();
        assert_eq!((listed.len(), listed[0].failed_tries, listed[0].last_error.as_str()), (1, 1, CUT_SHORT));
        assert_eq!(armed(), vec![(GIT_CANISTER_KEY.to_string(), ask, 60)]);
        // The timer's try finds it free, and one cut short in its send
        // leaves nothing kept, and a send counted.
        cut_short(attempt(GIT_CANISTER_KEY, ask, &never_sent, &runs));
        assert_eq!(pending(), vec![]);
        assert!(armed().is_empty());
        let counted = sends_of(GIT_SENDS_KEY, HASH, &destination().unwrap()).unwrap();
        assert_eq!((counted.sends, counted.landed.is_none()), (1, true));

        // The canister's own record, which is not counted: the same.
        cut_short(ask_with(canister_record(COMMIT, HASH).unwrap(), &never_sent, &no_info));
        assert_eq!(pending(), vec![]);
        // A try that ends is not one cut short.
        assert_eq!(block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &land, &no_info)), Ok(tx()));
        assert!(pending().is_empty() && armed().is_empty());
    }

    /// A send is the record the registry names only once its receipt says
    /// it succeeded. A broadcast accepted may never land: it can be
    /// dropped from every mempool, or revert. Until its receipt is found
    /// the same record asked again is kept and tried, its receipt read at
    /// most once an hour, and nothing sent; a reverted one goes out again,
    /// as one of the module's sends; and the operators' evm_reset_nonce,
    /// the recovery for a dropped transaction, lets it go out again.
    #[test]
    fn a_git_record_is_taken_as_recorded_only_once_its_receipt_says_so() {
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        crate::clock::set_test_now(1_000_000_000_000);
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(hex::decode(HASH).unwrap()) })
        };
        let sent = Cell::new(0u32);
        let land = async |_: Record| -> Result<TxOutcome, SendError> {
            sent.set(sent.get() + 1);
            Ok(TxOutcome { tx_hash: format!("0xr{}", sent.get()), nonce: 7, from: "0x02".into(), contract_address: None })
        };
        let ask = || block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &land, &runs));
        let reads = receipt_reads();
        assert_eq!(ask().unwrap().tx_hash, "0xr1");
        // No receipt yet: kept and tried, and nothing sent.
        let e = ask().unwrap_err();
        assert!(e.contains("0xr1") && e.contains("evm_reset_nonce") && e.contains("tried again"), "{e}");
        assert_eq!((sent.get(), receipt_reads() - reads), (1, 1));
        assert_eq!(pending().len(), 1, "kept, to be tried again");
        // Asked again within the hour: no second read; after it, one.
        ask().unwrap_err();
        assert_eq!((sent.get(), receipt_reads() - reads), (1, 1));
        crate::clock::set_test_now(1_000_000_000_000 + RECEIPT_READ_SECS * 1_000_000_000);
        ask().unwrap_err();
        assert_eq!((sent.get(), receipt_reads() - reads), (1, 2));
        // The operators reset the nonce: the transaction was dropped, and
        // the record goes out again.
        crate::evm::reset_next_nonce();
        assert_eq!(ask().unwrap().tx_hash, "0xr2");
        // That one reverted: it goes out again.
        receipt("0xr2", crate::evm::RECEIPT_REVERTED);
        assert_eq!(ask().unwrap().tx_hash, "0xr3");
        assert_eq!(sent.get(), GIT_SENDS_PER_MODULE, "each counted");
        // That one landed: the record, answered with it, read no more.
        receipt("0xr3", crate::evm::RECEIPT_SUCCESS);
        assert_eq!(ask().unwrap().tx_hash, "0xr3");
        let before = receipt_reads();
        assert_eq!(ask().unwrap().tx_hash, "0xr3");
        assert_eq!(receipt_reads(), before, "a landed record is not read again");
        assert!(pending().is_empty());
    }

    /// Each status a receipt can carry: success is the record; a revert
    /// lets it go out again; and one that says neither, unknown or a word
    /// this code does not know, is no record and no revert. It is kept,
    /// nothing is sent, and it is read again after the hour.
    #[test]
    fn a_receipt_of_unknown_status_is_neither_the_record_nor_a_revert() {
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        let t0 = 2_000_000_000_000u64;
        crate::clock::set_test_now(t0);
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(hex::decode(HASH).unwrap()) })
        };
        let sent = Cell::new(0u32);
        let land = async |_: Record| -> Result<TxOutcome, SendError> {
            sent.set(sent.get() + 1);
            Ok(TxOutcome { tx_hash: format!("0xu{}", sent.get()), nonce: 7, from: "0x02".into(), contract_address: None })
        };
        let ask = || block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &land, &runs));
        let hour = RECEIPT_READ_SECS * 1_000_000_000;
        let reads = receipt_reads();
        assert_eq!(ask().unwrap().tx_hash, "0xu1");
        for (n, status) in [crate::evm::RECEIPT_UNKNOWN, "", "pending"].into_iter().enumerate() {
            receipt("0xu1", status);
            crate::clock::set_test_now(t0 + hour * n as u64);
            let e = ask().unwrap_err();
            assert!(e.contains("0xu1") && e.contains("did not say whether it succeeded") && e.contains("tried again"), "{status:?}: {e}");
            assert_eq!(sent.get(), 1, "{status:?}: nothing sent again");
            assert_eq!(pending().len(), 1, "{status:?}: kept, not taken for the record");
            assert_eq!(receipt_reads() - reads, n as u32 + 1, "{status:?}: read once");
            // Within the hour it is not read again.
            ask().unwrap_err();
            assert_eq!(receipt_reads() - reads, n as u32 + 1);
        }
        // A revert lets it go out again.
        receipt("0xu1", crate::evm::RECEIPT_REVERTED);
        crate::clock::set_test_now(t0 + hour * 3);
        assert_eq!(ask().unwrap().tx_hash, "0xu2");
        assert_eq!(sent.get(), 2);
        // Success is the record: answered with it, kept no more.
        receipt("0xu2", crate::evm::RECEIPT_SUCCESS);
        assert_eq!(ask().unwrap().tx_hash, "0xu2");
        assert!(pending().is_empty());
        assert_eq!(sent.get(), 2);
    }

    /// A send is counted, and answered, for the registry it went to: the
    /// chain and the registry's address. After the operators point this
    /// canister at another registry or chain, the record goes out there,
    /// counted afresh; only an operator can change where it goes.
    #[test]
    fn a_git_record_goes_out_again_to_another_registry_or_chain() {
        configured();
        crate::peer::GIT.set(Principal::from_slice(&[6; 8]));
        let runs = async |_: Principal| -> Result<CanisterInfo, String> {
            Ok(CanisterInfo { controllers: vec![], module_hash: Some(hex::decode(HASH).unwrap()) })
        };
        let sent = Cell::new(0u32);
        let land = async |_: Record| -> Result<TxOutcome, SendError> {
            sent.set(sent.get() + 1);
            let tx = format!("0xd{}", sent.get());
            receipt(&tx, crate::evm::RECEIPT_SUCCESS);
            Ok(TxOutcome { tx_hash: tx, nonce: 7, from: "0x02".into(), contract_address: None })
        };
        let ask = || block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &land, &runs));
        assert_eq!(ask().unwrap().tx_hash, "0xd1");
        assert_eq!(ask().unwrap().tx_hash, "0xd1");
        crate::evm::set_registry("0x00000000000000000000000000000000000000bb".into()).unwrap();
        assert_eq!(ask().unwrap().tx_hash, "0xd2", "written to the registry now named");
        assert_eq!(ask().unwrap().tx_hash, "0xd2");
        crate::evm::set_config("aaaaa-aa".into(), "key".into(), 84532, vec!["https://rpc.example".into()]).unwrap();
        assert_eq!(ask().unwrap().tx_hash, "0xd3", "and on the chain now named");
        // Counted afresh there: the module's three sends to it are its own.
        let other = "c".repeat(40);
        block_on(ask_with(git_record(&other, HASH).unwrap(), &land, &runs)).unwrap();
        block_on(ask_with(git_record(COMMIT, HASH).unwrap(), &land, &runs)).unwrap();
        assert_eq!(sent.get(), 5);
        assert!(block_on(ask_with(git_record(&other, HASH).unwrap(), &land, &runs)).unwrap_err().contains("3 times"));
    }

    /// The bound is the git canister's: this canister's own record is
    /// asked only by its controller, its governor.
    #[test]
    fn the_canisters_own_record_is_not_held_to_the_git_records_bound() {
        configured();
        let sent = Cell::new(0);
        let land = async |_: Record| -> Result<TxOutcome, SendError> {
            sent.set(sent.get() + 1);
            Ok(tx())
        };
        for _ in 0..4 {
            block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &land, &no_info)).unwrap();
        }
        assert_eq!(sent.get(), 4);
    }

    /// An ask replaces what was kept under its key, and a try of the
    /// earlier ask, from a timer armed before, leaves it be.
    #[test]
    fn a_newer_ask_replaces_the_record_kept() {
        configured();
        let fail = async |_: Record| -> Result<TxOutcome, SendError> { Err(refused("down")) };
        block_on(ask_with(canister_record(COMMIT, HASH).unwrap(), &fail, &no_info)).unwrap_err();
        let earlier = ask_of();
        let newer_hash = "ab".repeat(32);
        block_on(ask_with(canister_record(COMMIT, &newer_hash).unwrap(), &fail, &no_info)).unwrap_err();
        let listed = pending();
        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].module_sha256.as_str(), listed[0].failed_tries), (newer_hash.as_str(), 1));
        let land = async |_: Record| -> Result<TxOutcome, SendError> { Ok(tx()) };
        assert!(matches!(block_on(attempt(CANISTER_KEY, earlier, &land, &no_info)), Tried::Dropped(_)));
        assert_eq!(pending()[0].module_sha256, newer_hash, "the newer record is kept");
    }
}
