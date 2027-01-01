//! The rules of the governor, a canister's only controller
//! (docs/GOVERNANCE.md, section 5): its proposals, ballots and log, the
//! ingress filter, and what each approver may send it in a day. The
//! canister itself (canisters/governor) adds the management canister's
//! calls and the endpoints; everything here runs in a host test.
//!
//! ic-git cannot move to a new canister id (its threshold signing keys are
//! bound to its principal), so instead of governing itself it is governed
//! by this one: a small canister whose only power is to change the target
//! canister's code or controllers, and only when its approvers have voted
//! for exactly that change under the K-of-N rule ic-git's own voters use
//! (ic-multisig: approvals less objections must reach K).
//!
//! A change is a proposal of one of three kinds:
//!
//! - **Upgrade**: install a module into the target in upgrade mode. The
//!   proposal names the module's sha256, the ic-git commit it is built from
//!   and the install argument; an approver stages the module's bytes here
//!   in chunks, and approvals are accepted only once the staged bytes hash
//!   to the named sha256. Approvers check that hash the way verified.json is
//!   made: rebuild the commit with tools/reproducible-build.sh. After the
//!   install, the target is asked to publish `ic-git#canister` (commit,
//!   module hash) to the registry, so the chain says what ic-git runs.
//! - **Policy**: replace the approvers and the threshold. K is never 0 and
//!   never above N.
//! - **Handover**: make another principal the target's only controller --
//!   a successor governor, or anyone the approvers choose. After it this
//!   canister is inert.
//!
//! A proposal executes the moment a ballot brings it to K. One its
//! approvers have turned down -- more of them reject or object than N - K,
//! so the rest cannot reach K alone -- can be withdrawn by any approver,
//! not only its proposer, so nobody can hold the open slots. There is no
//! emergency path and no other way in: the governor has no controllers
//! (it is made immutable once installed), so its own rules cannot be
//! changed either, only handed over from.
//!
//! Nobody tends a governor's cycles from inside: it has no controllers.
//! So it takes as little as it can of what it would pay for. A signed
//! message is taken from an approver alone (a withdrawal also from the
//! proposal's proposer), only with an argument the method can read and of
//! the size the method needs, and a read is not taken as an update at
//! all. What one approver may still send is counted by the day (calls,
//! bytes and executions), so an approver short of K cannot empty it, and
//! each proposer holds at most MAX_OPEN_EACH open proposals, so one
//! cannot hold every slot against the rest. A call from another canister
//! passes no filter and is paid for in part by its sender; nothing here
//! bounds those (docs/GOVERNOR.md, "What it costs").
//!
//! The canister never upgrades, so its state lives on the heap.

use candid::{CandidType, Principal};
use ic_dev_kit_rs::ingress::{self, Filter, Rule};
pub use ic_multisig::Decision;
use ic_multisig::{Approval, Approver, MemoryStore, Policy, Store, Subject, Tally};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The most the argument weighs of a call that names a proposal and no
/// more: `withdraw`, `execute`, `review`.
pub const MAX_SMALL_ARG_BYTES: usize = 64;
/// The most a `vote` weighs: a proposal, a decision and a reason.
pub const MAX_VOTE_ARG_BYTES: usize = 4 << 10;
/// At most this many proposals open at once for one proposer, so no one
/// approver holds every slot: the others always have theirs, for a change
/// of policy that drops the one.
pub const MAX_OPEN_EACH: usize = 2;
/// At most this many proposals open at once, so staged modules cannot fill
/// the heap: every approver's own, with room for none besides. Proposals
/// of proposers the policy has since dropped count here too, and any
/// approver can withdraw those once the approvers have turned them down.
pub const MAX_OPEN: usize = MAX_OPEN_EACH * MAX_APPROVERS;
/// The largest module that can be staged. ic-git's is under 3 MiB gzipped;
/// the IC takes chunked modules up to 100 MiB.
pub const MAX_MODULE_BYTES: usize = 32 << 20;
/// The largest install argument. ic-git's upgrade takes none.
pub const MAX_ARG_BYTES: usize = 64 << 10;
/// The IC caps a policy at ten controllers' worth of approvers by habit;
/// here it bounds the tally loop and the log's size.
pub const MAX_APPROVERS: usize = 16;
/// The management canister's chunk size limit, and the most one `stage`
/// carries.
pub const CHUNK_BYTES: usize = 1 << 20;
/// What a call's argument weighs besides its bytes of module or of
/// install argument: the Candid around them.
const ARG_ROOM_BYTES: usize = 4 << 10;
/// A day, for the allowances below: days of UTC, counted from the epoch.
pub const DAY_NS: u64 = 24 * 3600 * 1_000_000_000;
/// What one principal may send in a day. The governor pays for each
/// message it takes, some six million cycles and two thousand more a
/// byte, so a day of one approver's calls costs it at most a few billion
/// cycles and a day of bytes some seventy: the largest module staged
/// once, with room, or ic-git's ten times. A release is a dozen calls.
pub const CALLS_A_DAY: u32 = 256;
pub const BYTES_A_DAY: u64 = MAX_MODULE_BYTES as u64 + (1 << 20);
/// The executions one approver may start in a day, by the ballot that
/// reaches K or by `execute`. Each uploads the module to the target
/// again, some billions of cycles, and a proposal that fails can be tried
/// again without end.
pub const RUNS_A_DAY: u32 = 6;
/// The longest name of the method called after an upgrade.
pub const MAX_METHOD_NAME_BYTES: usize = 64;
/// An execution that has not finished after this long is presumed lost (a
/// trap after an await leaves its proposal marked executing), and the
/// proposal can be executed again or withdrawn. Every call an execution
/// makes returns well within it.
pub const STUCK_NS: u64 = 24 * 3600 * 1_000_000_000;
/// How long after an execution began an approver may start the target
/// (`State::may_start`), for one whose execution was lost between the
/// stop and the start: the target would otherwise answer nobody until
/// the proposal could be executed again (STUCK_NS). Every call an
/// execution makes returns well within it, the stop included, so an
/// approver cannot start a target under an install in progress.
pub const START_WAIT_NS: u64 = 30 * 60 * 1_000_000_000;
/// The most log entries one `log` call returns, and roughly the most bytes
/// (an Upgrade carries its install argument), well under the IC's reply
/// limit.
pub const LOG_PAGE_ENTRIES: usize = 100;
const LOG_PAGE_BYTES: usize = 1 << 20;
/// About the most one page of open proposals weighs. Every open proposal
/// together can weigh more than one reply carries (MAX_OPEN install
/// arguments of MAX_ARG_BYTES are 2 MiB), so a reader that must have them
/// all asks by the page.
const PROPOSAL_PAGE_BYTES: usize = 1 << 20;

// --- types on the wire --------------------------------------------------------

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct InitArgs {
    /// The canister this governor controls: ic-git (umobs on mainnet).
    pub target: Principal,
    pub approvers: Vec<Principal>,
    pub threshold: u32,
    /// The target's method to call after each upgrade, with the commit
    /// and the module's sha256 (two texts): where the new code is told
    /// what it is, to publish it. ic-git's is `registry_publish_canister`.
    /// None for a target with no such method.
    pub after_upgrade: Option<String>,
}

/// What a proposal would do.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// Install the module whose sha256 is `module_sha256` (hex) into the
    /// target in upgrade mode, with `arg`. `commit` is the ic-git commit
    /// (40 hex digits) it is built from.
    ///
    /// The target is stopped first and started after, whatever the
    /// install came to: stopped, it has no call waiting on an answer, so
    /// no answer arrives at code that did not send the call. `running`
    /// (`opt true`) installs into the target as it runs, as every
    /// governor before 0.3.0 did: for a target that will not stop, one of
    /// whose calls is never answered, which could otherwise never be
    /// upgraded again. The ballots are cast on it with the rest.
    Upgrade {
        commit: String,
        module_sha256: String,
        arg: Vec<u8>,
        running: Option<bool>,
    },
    /// Replace the approvers and the threshold.
    Policy {
        approvers: Vec<Principal>,
        threshold: u32,
    },
    /// Make `successor` the target's only controller.
    Handover { successor: Principal },
}

#[derive(CandidType, Clone, Debug)]
pub struct Ballot {
    pub approver: Principal,
    pub decision: Decision,
    pub reason: Option<String>,
    pub at_ns: u64,
}

#[derive(CandidType, Clone, Debug, PartialEq, Eq)]
pub struct Count {
    pub approvals: u32,
    pub objections: u32,
    pub required: u32,
    pub reached: bool,
}

#[derive(CandidType, Clone, Debug)]
pub struct ProposalView {
    pub id: u64,
    pub change: Change,
    pub proposer: Principal,
    pub at_ns: u64,
    /// Upgrade only: bytes staged so far, their sha256, and whether that is
    /// the proposal's module (approvals are taken only then).
    pub staged_bytes: u64,
    pub staged_sha256: String,
    pub ready: bool,
    pub ballots: Vec<Ballot>,
    pub count: Count,
    /// Why the last attempt to execute it failed, if one did.
    pub last_error: Option<String>,
}

#[derive(CandidType, Clone, Debug)]
pub struct ProposalPage {
    /// Open proposals from the requested id on, by id.
    pub proposals: Vec<ProposalView>,
    /// The id to ask from next, if there are more.
    pub next: Option<u64>,
    /// How many proposals are open.
    pub total: u64,
}

#[derive(CandidType, Clone, Debug)]
pub struct StageStatus {
    pub staged_bytes: u64,
    pub staged_sha256: String,
    pub ready: bool,
}

#[derive(CandidType, Clone, Debug)]
pub struct VoteOutcome {
    pub count: Count,
    /// Present when this ballot brought the proposal to K: what executing
    /// it did, or why it failed (it can then be retried with `execute`).
    pub executed: Option<Result<String, String>>,
}

#[derive(CandidType, Clone, Debug)]
pub struct LogEntry {
    pub id: u64,
    pub change: Change,
    pub proposer: Principal,
    pub ballots: Vec<Ballot>,
    pub at_ns: u64,
    /// "executed: ...", or "withdrawn".
    pub outcome: String,
}

#[derive(CandidType, Clone, Debug)]
pub struct LogPage {
    /// Entries from the requested position on, oldest first.
    pub entries: Vec<LogEntry>,
    /// The position to ask for next, if there are more.
    pub next: Option<u64>,
    /// How many entries the log holds.
    pub total: u64,
}

#[derive(CandidType, Clone, Debug)]
pub struct Info {
    pub target: Principal,
    pub approvers: Vec<Principal>,
    pub threshold: u32,
    /// Set once a Handover has executed; the governor is inert after it.
    pub handed_over_to: Option<Principal>,
    pub version: String,
    /// The target's method called after each upgrade, if any.
    pub after_upgrade: Option<String>,
}

// --- state ----------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Phase {
    Open,
    /// Claimed by the execution that started at `since_ns`.
    Executing { since_ns: u64 },
}

#[derive(Clone, Debug)]
pub struct Proposal {
    pub id: u64,
    pub change: Change,
    pub proposer: Principal,
    at_ns: u64,
    pub module: Vec<u8>,
    /// The running hash of `module` and its hex digest, kept as chunks
    /// arrive so nothing rehashes the whole module.
    hasher: Sha256,
    staged_sha256: String,
    phase: Phase,
    last_error: Option<String>,
}

impl Proposal {
    /// Executing, and not presumed lost (STUCK_NS).
    fn executing(&self, now: u64) -> bool {
        match self.phase {
            Phase::Executing { since_ns } => now.saturating_sub(since_ns) < STUCK_NS,
            Phase::Open => false,
        }
    }

    /// Whether the staged bytes are the proposal's module (always, for a
    /// change with no module).
    fn ready(&self) -> bool {
        match &self.change {
            Change::Upgrade { module_sha256, .. } => self.staged_sha256 == *module_sha256,
            _ => true,
        }
    }
}

/// What one principal has sent on the day `State::day`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Used {
    calls: u32,
    bytes: u64,
    runs: u32,
}

pub struct State {
    me: Principal,
    target: Principal,
    after_upgrade: Option<String>,
    policy: Policy,
    next_id: u64,
    proposals: BTreeMap<u64, Proposal>,
    ballots: MemoryStore,
    log: Vec<LogEntry>,
    handed_over_to: Option<Principal>,
    /// The day (`now / DAY_NS`) `used` counts, and what each principal has
    /// sent on it: approvers and the proposers of open proposals, no one
    /// else, and emptied when the day changes.
    day: u64,
    used: BTreeMap<Principal, Used>,
}

// --- rules (host-testable) ------------------------------------------------------

/// A policy as the governor accepts it: 1 to MAX_APPROVERS approvers, none
/// anonymous, and a threshold of at least 1 and at most N.
pub fn policy_of(approvers: &[Principal], threshold: u32) -> Result<Policy, String> {
    if approvers.is_empty() || approvers.len() > MAX_APPROVERS {
        return Err(format!("name 1 to {MAX_APPROVERS} approvers"));
    }
    if approvers.contains(&Principal::anonymous()) {
        return Err("the anonymous principal cannot be an approver".into());
    }
    let p = Policy::new(approvers.iter().map(|a| Approver::from(*a)), threshold);
    if threshold == 0 {
        return Err("the threshold must be at least 1".into());
    }
    if threshold as usize > p.approvers.len() {
        return Err(format!(
            "the threshold {threshold} is above the {} approvers",
            p.approvers.len()
        ));
    }
    p.validate().map_err(|e| e.to_string())?;
    Ok(p)
}

/// A method's name as the governor will call it on its target: letters,
/// digits and underscores, at most MAX_METHOD_NAME_BYTES.
pub fn method_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_METHOD_NAME_BYTES {
        return Err(format!("after_upgrade names a method of 1 to {MAX_METHOD_NAME_BYTES} characters"));
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err("after_upgrade names a method in letters, digits and underscores".into());
    }
    Ok(())
}

/// The proposal a call's argument names first, when it starts with a nat64.
fn first_id(arg: &[u8]) -> Option<u64> {
    candid::de::IDLDeserialize::new(arg).ok()?.get_value::<u64>().ok()
}

/// Lowercase hex of exactly 2 * n digits.
fn hex_of_len(s: &str, n: usize, what: &str) -> Result<Vec<u8>, String> {
    if s.len() != 2 * n || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(format!("{what} must be {} lowercase hex digits", 2 * n));
    }
    hex::decode(s).map_err(|e| e.to_string())
}

/// Whether an upgrade installs into the target as it runs
/// (`Change::Upgrade::running`), where the rule is to stop it first.
pub fn stays_running(running: &Option<bool>) -> bool {
    *running == Some(true)
}

/// Refuse a change that could never execute, or would leave the target
/// beyond any vote, before anyone votes on it. `me` is the governor.
pub fn check(change: &Change, me: Principal, target: Principal) -> Result<(), String> {
    match change {
        Change::Upgrade { commit, module_sha256, arg, .. } => {
            hex_of_len(commit, 20, "commit")?;
            hex_of_len(module_sha256, 32, "module_sha256")?;
            if arg.len() > MAX_ARG_BYTES {
                return Err(format!("the install argument is over {MAX_ARG_BYTES} bytes"));
            }
            Ok(())
        }
        Change::Policy { approvers, threshold } => policy_of(approvers, *threshold).map(|_| ()),
        Change::Handover { successor } => {
            if *successor == Principal::anonymous() {
                Err("the successor cannot be the anonymous principal".into())
            } else if *successor == target {
                Err("the target cannot control itself through a handover".into())
            } else if *successor == me {
                // The governor is inert after a handover, so the target
                // would be left with an inert controller and nothing else.
                Err("a handover must be to someone other than this governor".into())
            } else {
                Ok(())
            }
        }
    }
}

/// What the ballots on a proposal are cast on: everything that would
/// happen if it executed, bound to this governor, its target and the
/// proposal's id, so a ballot means one change and nothing else.
pub fn subject(me: Principal, target: Principal, id: u64, change: &Change) -> Subject {
    let what = match change {
        Change::Upgrade { commit, module_sha256, arg, running } => format!(
            "upgrade {commit} {module_sha256} {}{}",
            hex::encode(Sha256::digest(arg)),
            if stays_running(running) { " running" } else { "" }
        ),
        Change::Policy { approvers, threshold } => {
            let mut a: Vec<String> = approvers.iter().map(|p| p.to_text()).collect();
            a.sort();
            a.dedup();
            format!("policy {threshold} {}", a.join(" "))
        }
        Change::Handover { successor } => format!("handover {successor}"),
    };
    let bytes = format!("ic-git-governor/v1\n{me}\n{target}\n{id}\n{what}");
    Subject::of_bytes("governor", bytes.as_bytes())
}

fn count(t: &Tally) -> Count {
    Count {
        approvals: t.approvals,
        objections: t.objections,
        required: t.required,
        reached: t.reached,
    }
}

fn ballots_view(list: &[Approval]) -> Vec<Ballot> {
    list.iter()
        .filter_map(|a| {
            Some(Ballot {
                approver: a.approver.principal()?,
                decision: a.decision,
                reason: a.reason.clone(),
                at_ns: a.at_ns,
            })
        })
        .collect()
}

impl State {
    /// A governor `me` of `target`, as its init makes it.
    pub fn new(me: Principal, args: InitArgs) -> Result<State, String> {
        let policy = policy_of(&args.approvers, args.threshold)?;
        if args.target == me {
            return Err("the governor cannot govern itself".into());
        }
        if let Some(name) = &args.after_upgrade {
            method_name(name)?;
        }
        Ok(State {
            me,
            target: args.target,
            after_upgrade: args.after_upgrade,
            policy,
            next_id: 1,
            proposals: BTreeMap::new(),
            ballots: MemoryStore::default(),
            log: Vec::new(),
            handed_over_to: None,
            day: 0,
            used: BTreeMap::new(),
        })
    }

    pub fn target(&self) -> Principal {
        self.target
    }

    /// The target's method to call after an upgrade, if any.
    pub fn after_upgrade(&self) -> Option<&str> {
        self.after_upgrade.as_deref()
    }

    pub fn info(&self) -> Info {
        Info {
            target: self.target,
            approvers: self.policy.approvers.iter().filter_map(|a| a.principal()).collect(),
            threshold: self.policy.threshold,
            handed_over_to: self.handed_over_to,
            version: env!("CARGO_PKG_VERSION").to_string(),
            after_upgrade: self.after_upgrade.clone(),
        }
    }

    /// Every open proposal. With many large install arguments open this
    /// is more than a reply carries; `views_page` always answers.
    pub fn views(&self) -> Vec<ProposalView> {
        self.proposals.values().map(|p| self.view(p)).collect()
    }

    /// The open proposals whose ids are `from` or later, by id: at most
    /// `max`, at most MAX_OPEN, and about PROPOSAL_PAGE_BYTES (at least
    /// one, if any remain). The position is an id, so a proposal closed
    /// between two pages moves none of the others out of the second.
    pub fn views_page(&self, from: u64, max: u32) -> ProposalPage {
        let max = (max as usize).clamp(1, MAX_OPEN);
        let mut proposals = Vec::new();
        let mut bytes = 0;
        let mut next = None;
        for p in self.proposals.range(from..).map(|(_, p)| p) {
            let v = self.view(p);
            let size = view_size(&v);
            if proposals.len() == max || (!proposals.is_empty() && bytes + size > PROPOSAL_PAGE_BYTES) {
                next = Some(p.id);
                break;
            }
            bytes += size;
            proposals.push(v);
        }
        ProposalPage { proposals, next, total: self.proposals.len() as u64 }
    }

    /// One open proposal, for an approver about to vote on it (`review`).
    pub fn review(&self, who: Principal, id: u64) -> Result<ProposalView, String> {
        self.require_approver(who)?;
        self.proposals.get(&id).map(|p| self.view(p)).ok_or_else(|| "no such open proposal".into())
    }

    fn subject_of(&self, p: &Proposal) -> Subject {
        subject(self.me, self.target, p.id, &p.change)
    }

    fn tally_of(&self, p: &Proposal) -> Tally {
        let s = self.subject_of(p);
        let ballots = ic_multisig::Ballots::assume_checked(&s, self.ballots.load(&s));
        ic_multisig::tally_checked(&self.policy, &s, &ballots)
    }

    /// Whether the approvers have turned the proposal down: more of them
    /// reject or object than N - K, so the rest cannot reach K alone.
    fn refused(&self, p: &Proposal) -> bool {
        let t = self.tally_of(p);
        let n = self.policy.approvers.len() as u32;
        t.rejections + t.objections > n - self.policy.threshold
    }

    fn view(&self, p: &Proposal) -> ProposalView {
        let s = self.subject_of(p);
        ProposalView {
            id: p.id,
            change: p.change.clone(),
            proposer: p.proposer,
            at_ns: p.at_ns,
            staged_bytes: p.module.len() as u64,
            staged_sha256: p.staged_sha256.clone(),
            ready: p.ready(),
            ballots: ballots_view(&self.ballots.load(&s)),
            count: count(&self.tally_of(p)),
            last_error: p.last_error.clone(),
        }
    }

    pub fn require_approver(&self, who: Principal) -> Result<(), String> {
        if self.policy.is_approver(&Approver::from(who)) {
            Ok(())
        } else {
            Err("only an approver of this governor can do that".into())
        }
    }

    /// Is a signed message taken at all (`inspect_message`)? Each answer
    /// is a refusal of the method's own or wider, so what is refused here
    /// the method would refuse: a change is an approver's while the
    /// governor is live, a withdrawal also its proposal's proposer's, who
    /// may no longer be one, each with an argument of the size the method
    /// needs and within what the sender may still send today. A read has
    /// no line here: it is a query, and no one's as an update (RULES).
    pub fn takes(&self, method: &str, who: Principal, arg: &[u8], now: u64) -> Result<(), String> {
        let at_most = |max: usize| {
            if arg.len() <= max {
                Ok(())
            } else {
                Err(format!("{method}: the argument is {} bytes, and a call of it carries at most {max}", arg.len()))
            }
        };
        self.require_live()?;
        match method {
            "propose" => {
                self.require_approver(who)?;
                at_most(MAX_ARG_BYTES + ARG_ROOM_BYTES)?;
            }
            "stage" => {
                self.require_approver(who)?;
                at_most(CHUNK_BYTES + ARG_ROOM_BYTES)?;
            }
            "vote" => {
                self.require_approver(who)?;
                at_most(MAX_VOTE_ARG_BYTES)?;
            }
            "execute" | "review" | "start" => {
                self.require_approver(who)?;
                at_most(MAX_SMALL_ARG_BYTES)?;
            }
            "withdraw" => {
                at_most(MAX_SMALL_ARG_BYTES)?;
                let own = first_id(arg)
                    .and_then(|id| self.proposals.get(&id))
                    .is_some_and(|p| p.proposer == who);
                if !own {
                    self.require_approver(who)?;
                }
            }
            _ => return Err(format!("{method}: this canister takes no such call")),
        }
        self.within(method, &who, arg.len(), now)
    }

    /// Has `who` room left today for a call of `arg_len` bytes?
    fn within(&self, method: &str, who: &Principal, arg_len: usize, now: u64) -> Result<(), String> {
        let u = self.used_by(who, now);
        if u.calls >= CALLS_A_DAY {
            return Err(format!(
                "{method}: {who} has sent this governor {CALLS_A_DAY} calls today, a day's allowance; the next day starts at 00:00 UTC"
            ));
        }
        // A call no heavier than a ballot is bounded by the count above
        // alone, so an approver who has staged a day's bytes still votes.
        if arg_len > MAX_VOTE_ARG_BYTES && u.bytes + arg_len as u64 > BYTES_A_DAY {
            return Err(format!(
                "{method}: {who} has sent this governor {} bytes today, and with this call's {arg_len} would pass {BYTES_A_DAY}, a day's allowance; the next day starts at 00:00 UTC",
                u.bytes
            ));
        }
        Ok(())
    }

    fn used_by(&self, who: &Principal, now: u64) -> Used {
        if now / DAY_NS == self.day {
            self.used.get(who).copied().unwrap_or_default()
        } else {
            Used::default()
        }
    }

    fn used_mut(&mut self, who: Principal, now: u64) -> &mut Used {
        let day = now / DAY_NS;
        if day != self.day {
            self.day = day;
            self.used.clear();
        }
        self.used.entry(who).or_default()
    }

    /// The start of every change's method: the filter's answer again, for
    /// a message no filter saw (another canister's, or a replica's that
    /// skipped it), and the call counted against its sender's day. Counted
    /// whatever the call then does: it was paid for.
    pub fn enter(&mut self, method: &str, who: Principal, arg: &[u8], now: u64) -> Result<(), String> {
        self.takes(method, who, arg, now)?;
        let u = self.used_mut(who, now);
        u.calls += 1;
        u.bytes += arg.len() as u64;
        Ok(())
    }

    /// May the target be started now, apart from an execution (`start`)?
    /// Not while one is under way and may yet be between its stop and
    /// its install (START_WAIT_NS): started then, the target would be
    /// installed into as it runs, by one approver's call and no vote.
    /// Starting a target that runs changes nothing.
    pub fn may_start(&self, now: u64) -> Result<(), String> {
        self.require_live()?;
        match self.proposals.values().find_map(|p| match p.phase {
            Phase::Executing { since_ns } if now.saturating_sub(since_ns) < START_WAIT_NS => Some((p.id, since_ns)),
            _ => None,
        }) {
            Some((id, since)) => Err(format!(
                "proposal {id} began executing {} seconds ago and starts the target itself; if it has not finished {} minutes after it began, start the target then",
                now.saturating_sub(since) / 1_000_000_000,
                START_WAIT_NS / 60_000_000_000
            )),
            None => Ok(()),
        }
    }

    pub fn require_live(&self) -> Result<(), String> {
        match self.handed_over_to {
            Some(s) => Err(format!("the target was handed over to {s}; this governor is inert")),
            None => Ok(()),
        }
    }

    pub fn open(&mut self, who: Principal, change: Change, now: u64) -> Result<u64, String> {
        self.require_live()?;
        self.require_approver(who)?;
        check(&change, self.me, self.target)?;
        if self.proposals.values().filter(|p| p.proposer == who).count() >= MAX_OPEN_EACH {
            return Err(format!(
                "{MAX_OPEN_EACH} proposals of yours are open; execute or withdraw one first"
            ));
        }
        if self.proposals.len() >= MAX_OPEN {
            return Err(format!(
                "{MAX_OPEN} proposals are open; execute or withdraw one first \
                 (any approver can withdraw one the approvers have turned down)"
            ));
        }
        let id = self.next_id;
        self.next_id += 1;
        self.proposals.insert(
            id,
            Proposal {
                id,
                change,
                proposer: who,
                at_ns: now,
                module: Vec::new(),
                hasher: Sha256::new(),
                staged_sha256: hex::encode(Sha256::digest(b"")),
                phase: Phase::Open,
                last_error: None,
            },
        );
        Ok(id)
    }

    /// Write `chunk` at `offset`. Only the next offset extends the module;
    /// a chunk the governor already holds at that offset is accepted and
    /// changes nothing, so a call retried after an unknown outcome cannot
    /// add its bytes twice.
    pub fn stage(&mut self, who: Principal, id: u64, offset: u64, chunk: &[u8], now: u64) -> Result<StageStatus, String> {
        self.require_live()?;
        self.require_approver(who)?;
        let p = self.proposals.get_mut(&id).ok_or("no such open proposal")?;
        if !matches!(p.change, Change::Upgrade { .. }) {
            return Err("only an upgrade proposal has a module to stage".into());
        }
        if p.executing(now) {
            return Err("the proposal is executing".into());
        }
        let held = p.module.len() as u64;
        let end = offset.checked_add(chunk.len() as u64).ok_or("offset overflow")?;
        if offset < held && end <= held {
            if p.module[offset as usize..end as usize] != *chunk {
                return Err(format!("different bytes are already staged at offset {offset}"));
            }
        } else if offset != held {
            return Err(format!("expected offset {held}"));
        } else if p.ready() {
            return Err("the module is already staged".into());
        } else if p.module.len() + chunk.len() > MAX_MODULE_BYTES {
            return Err(format!("the module would exceed {MAX_MODULE_BYTES} bytes"));
        } else {
            p.module.extend_from_slice(chunk);
            p.hasher.update(chunk);
            p.staged_sha256 = hex::encode(p.hasher.clone().finalize());
        }
        Ok(StageStatus {
            staged_bytes: p.module.len() as u64,
            staged_sha256: p.staged_sha256.clone(),
            ready: p.ready(),
        })
    }

    /// Record a ballot; returns the new count and whether to execute now.
    pub fn cast(
        &mut self,
        who: Principal,
        id: u64,
        decision: Decision,
        reason: Option<String>,
        now: u64,
    ) -> Result<Count, String> {
        self.require_live()?;
        let p = self.proposals.get(&id).ok_or("no such open proposal")?;
        if p.executing(now) {
            return Err("the proposal is executing".into());
        }
        // Only an approval waits for the module: turning a proposal down
        // must not depend on anyone staging it.
        if decision == Decision::Approve && !p.ready() {
            return Err("stage the whole module before approving: the staged bytes do not hash to module_sha256".into());
        }
        let s = self.subject_of(p);
        let mut approval = Approval::new(Approver::from(who), decision, now);
        if let Some(r) = reason {
            approval = approval.with_reason(r);
        }
        let t = ic_multisig::record(&mut self.ballots, &self.policy, &s, approval)
            .map_err(|e| e.to_string())?;
        Ok(count(&t))
    }

    /// Drop an open proposal: its proposer's at any time, any approver's
    /// once the approvers have turned it down.
    pub fn withdraw(&mut self, who: Principal, id: u64, now: u64) -> Result<(), String> {
        self.require_live()?;
        let p = self.proposals.get(&id).ok_or("no such open proposal")?;
        if p.proposer != who {
            self.require_approver(who)?;
            if !self.refused(p) {
                return Err("only the proposer can withdraw a proposal the approvers have not turned down".into());
            }
        }
        if p.executing(now) {
            return Err("the proposal is executing".into());
        }
        let p = self.proposals.remove(&id).expect("present");
        self.close(p, now, "withdrawn".into());
        Ok(())
    }

    fn close(&mut self, p: Proposal, now: u64, outcome: String) {
        let s = self.subject_of(&p);
        let ballots = ballots_view(&self.ballots.load(&s));
        self.ballots.save(&s, Vec::new());
        self.log.push(LogEntry {
            id: p.id,
            change: p.change,
            proposer: p.proposer,
            ballots,
            at_ns: now,
            outcome,
        });
    }

    /// Claim a reached proposal for execution by `who`, as of `now` (which
    /// also names this attempt for `finish`). An execution older than
    /// STUCK_NS no longer holds its claim. Each attempt is one of the
    /// RUNS_A_DAY of the approver who started it.
    pub fn begin(&mut self, who: Principal, id: u64, now: u64) -> Result<Proposal, String> {
        self.require_live()?;
        self.require_approver(who)?;
        if self.used_by(&who, now).runs >= RUNS_A_DAY {
            return Err(format!(
                "{who} has started {RUNS_A_DAY} executions today, a day's allowance; another approver can execute it, or the next day starts at 00:00 UTC"
            ));
        }
        if self.proposals.values().any(|p| p.executing(now)) {
            return Err("another proposal is executing; retry with execute".into());
        }
        let p = self.proposals.get(&id).ok_or("no such open proposal")?;
        if !p.ready() {
            return Err("the module is not staged".into());
        }
        if !self.tally_of(p).reached {
            return Err("the proposal has not reached its threshold".into());
        }
        self.used_mut(who, now).runs += 1;
        let p = self.proposals.get_mut(&id).expect("present");
        p.phase = Phase::Executing { since_ns: now };
        Ok(p.clone())
    }

    /// Record the outcome of the attempt that `begin` started at
    /// `started`. An attempt that lost its claim (STUCK_NS) and was
    /// superseded records nothing; the attempt that holds it will.
    pub fn finish(&mut self, id: u64, started: u64, result: Result<Executed, String>, now: u64) {
        let Some(p) = self.proposals.get_mut(&id) else { return };
        if p.phase != (Phase::Executing { since_ns: started }) {
            return;
        }
        p.phase = Phase::Open;
        match result {
            Ok(done) => {
                let p = self.proposals.remove(&id).expect("present");
                if let Some(pol) = done.policy {
                    self.policy = pol;
                }
                if let Change::Handover { successor } = &p.change {
                    self.handed_over_to = Some(*successor);
                }
                self.close(p, now, format!("executed: {}", done.note));
            }
            Err(e) => p.last_error = Some(e),
        }
    }

    /// The log from position `from`, at most `max` entries and about
    /// LOG_PAGE_BYTES (at least one entry, if any remain).
    pub fn log_page(&self, from: u64, max: u32) -> LogPage {
        let total = self.log.len() as u64;
        let start = from.min(total) as usize;
        let max = (max as usize).clamp(1, LOG_PAGE_ENTRIES);
        let mut entries = Vec::new();
        let mut bytes = 0;
        for e in &self.log[start..] {
            let size = entry_size(e);
            if entries.len() == max || (!entries.is_empty() && bytes + size > LOG_PAGE_BYTES) {
                break;
            }
            bytes += size;
            entries.push(e.clone());
        }
        let end = (start + entries.len()) as u64;
        LogPage {
            entries,
            next: (end < total).then_some(end),
            total,
        }
    }
}

/// A generous estimate of a change's encoded size.
fn change_size(change: &Change) -> usize {
    match change {
        Change::Upgrade { arg, .. } => arg.len(),
        Change::Policy { approvers, .. } => approvers.len() * 32,
        Change::Handover { .. } => 0,
    }
}

fn ballots_size(ballots: &[Ballot]) -> usize {
    ballots.iter().map(|b| 64 + b.reason.as_ref().map_or(0, |r| r.len())).sum()
}

/// A generous estimate of a log entry's encoded size.
fn entry_size(e: &LogEntry) -> usize {
    256 + change_size(&e.change) + ballots_size(&e.ballots) + e.outcome.len()
}

/// A generous estimate of an open proposal's encoded size.
fn view_size(v: &ProposalView) -> usize {
    512 + change_size(&v.change) + ballots_size(&v.ballots) + v.last_error.as_ref().map_or(0, |e| e.len())
}

/// What an execution did: a note for the log and, for a Policy change,
/// the policy now in force.
pub struct Executed {
    pub note: String,
    pub policy: Option<Policy>,
}

// --- the ingress filter ------------------------------------------------------------

/// The governor's methods as ingress messages. A change is read by the
/// governor itself (`State::takes`). A read is a query, and as an update
/// it is no one's: the rule is an operator's, and the governor has none.
/// An approver who wants a certified answer before a ballot asks `review`.
pub const RULES: &[(&str, Rule)] = &[
    ("propose", Rule::Inspect),
    ("stage", Rule::Inspect),
    ("vote", Rule::Inspect),
    ("execute", Rule::Inspect),
    ("withdraw", Rule::Inspect),
    ("review", Rule::Inspect),
    ("start", Rule::Inspect),
    ("info", Rule::Operator),
    ("proposals", Rule::Operator),
    ("proposals_page", Rule::Operator),
    ("log", Rule::Operator),
    ("cycle_balance", Rule::Operator),
];

/// The filter over a governor's state at `now_ns`. A change's argument
/// must be one its method can read (`readable`): an argument that is not
/// would be paid for and trap before the method could count it, so the
/// filter reads it first, where reading costs nothing.
pub struct Ingress<'a> {
    pub state: &'a State,
    pub now_ns: u64,
}

impl Filter for Ingress<'_> {
    fn rule(&self, method: &str) -> Option<Rule> {
        ingress::find(RULES, method)
    }

    fn is_operator(&self, _who: &Principal) -> bool {
        false
    }

    fn inspect(&self, method: &str, who: &Principal, arg: &[u8]) -> Result<(), String> {
        self.state.takes(method, *who, arg, self.now_ns)?;
        if readable(method, arg) {
            Ok(())
        } else {
            Err(format!("{method}: the argument is not this call's"))
        }
    }
}

/// Is `arg` one `method` can read? The types are the methods' own
/// (canisters/governor), so what passes here decodes there.
pub fn readable(method: &str, arg: &[u8]) -> bool {
    use candid::{decode_args, decode_one};
    match method {
        "propose" => decode_one::<Change>(arg).is_ok(),
        "stage" => decode_args::<(u64, u64, Vec<u8>)>(arg).is_ok(),
        "vote" => decode_args::<(u64, Decision, Option<String>)>(arg).is_ok(),
        "execute" | "withdraw" | "review" => decode_one::<u64>(arg).is_ok(),
        "start" => decode_args::<()>(arg).is_ok(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(n: u8) -> Principal {
        Principal::from_slice(&[n; 29])
    }

    fn state(approvers: &[Principal], k: u32) -> State {
        let args = InitArgs { target: p(101), approvers: approvers.to_vec(), threshold: k, after_upgrade: None };
        State::new(p(100), args).unwrap()
    }

    fn done(note: &str) -> Result<Executed, String> {
        Ok(Executed { note: note.into(), policy: None })
    }

    fn upgrade(module: &[u8]) -> Change {
        Change::Upgrade {
            commit: "ab".repeat(20),
            module_sha256: hex::encode(Sha256::digest(module)),
            arg: vec![],
            running: None,
        }
    }

    /// An approver may start the target, for one an execution left
    /// stopped, but not while an execution may still be at its install.
    #[test]
    fn the_target_is_started_apart_from_an_execution_only_once_one_is_overdue() {
        let a = p(1);
        let mut s = state(&[a], 1);
        assert!(s.takes("start", a, &candid::encode_args(()).unwrap(), 0).is_ok());
        assert!(s.takes("start", p(9), &candid::encode_args(()).unwrap(), 0).is_err(), "approvers only");
        assert!(readable("start", &candid::encode_args(()).unwrap()));
        assert!(s.may_start(0).is_ok(), "nothing executes");
        let id = s.open(a, upgrade(b"m"), 0).unwrap();
        s.stage(a, id, 0, b"m", 0).unwrap();
        s.cast(a, id, Decision::Approve, None, 0).unwrap();
        s.begin(a, id, 1_000).unwrap();
        assert!(s.may_start(1_000 + START_WAIT_NS - 1).unwrap_err().contains("starts the target itself"));
        assert!(s.may_start(1_000 + START_WAIT_NS).is_ok(), "overdue: lost, or as good as");
        s.finish(id, 1_000, done("upgraded"), 2_000);
        assert!(s.may_start(2_000).is_ok(), "finished");
    }

    #[test]
    fn policy_rules() {
        assert!(policy_of(&[], 1).is_err());
        assert!(policy_of(&[p(1)], 0).unwrap_err().contains("at least 1"));
        assert!(policy_of(&[p(1)], 2).unwrap_err().contains("above"));
        // A duplicate counts once, so 2 of [a, a] is above N.
        assert!(policy_of(&[p(1), p(1)], 2).is_err());
        assert!(policy_of(&[Principal::anonymous()], 1).is_err());
        assert!(policy_of(&[p(1), p(2)], 2).is_ok());
    }

    #[test]
    fn changes_are_checked_when_proposed() {
        let (me, t) = (p(100), p(101));
        let bad = Change::Upgrade { commit: "xyz".into(), module_sha256: "00".repeat(32), arg: vec![], running: None };
        assert!(check(&bad, me, t).unwrap_err().contains("commit"));
        let upper = Change::Upgrade { commit: "AB".repeat(20), module_sha256: "00".repeat(32), arg: vec![], running: None };
        assert!(check(&upper, me, t).is_err());
        assert!(check(&Change::Handover { successor: t }, me, t).is_err());
        assert!(check(&Change::Handover { successor: me }, me, t).unwrap_err().contains("this governor"));
        assert!(check(&Change::Handover { successor: Principal::anonymous() }, me, t).is_err());
        assert!(check(&Change::Policy { approvers: vec![p(1)], threshold: 0 }, me, t).is_err());
        assert!(check(&upgrade(b"m"), me, t).is_ok());
    }

    #[test]
    fn the_subject_binds_everything() {
        let (me, t) = (p(100), p(101));
        let a = subject(me, t, 1, &upgrade(b"m"));
        assert_ne!(a, subject(me, t, 2, &upgrade(b"m")), "the id");
        assert_ne!(a, subject(p(99), t, 1, &upgrade(b"m")), "the governor");
        assert_ne!(a, subject(me, p(98), 1, &upgrade(b"m")), "the target");
        assert_ne!(a, subject(me, t, 1, &upgrade(b"n")), "the module");
        // Whether the target is stopped for the install is part of what
        // a ballot is on; saying it is, in so many words, is the same
        // change as not saying.
        let running = |r: Option<bool>| {
            let mut u = upgrade(b"m");
            if let Change::Upgrade { running, .. } = &mut u {
                *running = r;
            }
            u
        };
        assert_ne!(a, subject(me, t, 1, &running(Some(true))), "into a running target");
        assert_eq!(a, subject(me, t, 1, &running(Some(false))));
        let mut with_arg = upgrade(b"m");
        if let Change::Upgrade { arg, .. } = &mut with_arg {
            arg.push(1);
        }
        assert_ne!(a, subject(me, t, 1, &with_arg), "the argument");
        // Approver order and repeats do not matter; the set does.
        let x = Change::Policy { approvers: vec![p(1), p(2)], threshold: 1 };
        let y = Change::Policy { approvers: vec![p(2), p(1), p(2)], threshold: 1 };
        assert_eq!(subject(me, t, 1, &x), subject(me, t, 1, &y));
    }

    #[test]
    fn only_approvers_propose_stage_and_vote() {
        let mut s = state(&[p(1)], 1);
        assert!(s.open(p(2), upgrade(b"m"), 0).unwrap_err().contains("approver"));
        let id = s.open(p(1), upgrade(b"m"), 0).unwrap();
        assert!(s.stage(p(2), id, 0, b"m", 0).unwrap_err().contains("approver"));
        s.stage(p(1), id, 0, b"m", 0).unwrap();
        assert!(s.cast(p(2), id, Decision::Approve, None, 1).is_err());
    }

    #[test]
    fn ballots_wait_for_the_whole_module() {
        let mut s = state(&[p(1)], 1);
        let id = s.open(p(1), upgrade(b"module"), 0).unwrap();
        assert!(s.cast(p(1), id, Decision::Approve, None, 1).unwrap_err().contains("stage"));
        let st = s.stage(p(1), id, 0, b"mod", 0).unwrap();
        assert!(!st.ready);
        assert!(s.stage(p(1), id, 5, b"le", 0).unwrap_err().contains("expected offset 3"));
        // A retry of a chunk already held changes nothing; different bytes
        // at a held offset are refused.
        assert_eq!(s.stage(p(1), id, 0, b"mod", 0).unwrap().staged_bytes, 3);
        assert!(s.stage(p(1), id, 0, b"MOD", 0).unwrap_err().contains("different bytes"));
        let st = s.stage(p(1), id, 3, b"ule", 0).unwrap();
        assert!(st.ready);
        assert!(s.stage(p(1), id, 3, b"ule", 0).unwrap().ready, "a retry after the last chunk");
        assert!(s.stage(p(1), id, 6, b"x", 0).unwrap_err().contains("already staged"));
        assert!(s.cast(p(1), id, Decision::Approve, None, 1).unwrap().reached);
    }

    #[test]
    fn objections_hold_and_policy_changes_apply_on_finish() {
        let (a, b, c) = (p(1), p(2), p(3));
        let mut s = state(&[a], 1);
        let grow = Change::Policy { approvers: vec![a, b, c], threshold: 2 };
        let id = s.open(a, grow, 0).unwrap();
        assert!(s.cast(a, id, Decision::Approve, None, 1).unwrap().reached);
        s.begin(a, id, 2).unwrap();
        let pol = policy_of(&[a, b, c], 2).unwrap();
        s.finish(id, 2, Ok(Executed { note: "policy".into(), policy: Some(pol) }), 2);
        assert_eq!(s.policy.threshold, 2);
        assert_eq!(s.log.len(), 1);
        assert!(s.log[0].outcome.starts_with("executed"));

        let id = s.open(b, Change::Handover { successor: p(9) }, 3).unwrap();
        assert!(!s.cast(a, id, Decision::Approve, None, 4).unwrap().reached);
        assert!(s.cast(c, id, Decision::Object, None, 5).is_err(), "an objection needs a reason");
        let n = s.cast(c, id, Decision::Object, Some("not yet".into()), 5).unwrap();
        assert_eq!(n.objections, 1);
        // 2 approvals - 1 objection < 2.
        assert!(!s.cast(b, id, Decision::Approve, None, 6).unwrap().reached);
        assert!(s.begin(a, id, 7).unwrap_err().contains("not reached"));
        // Withdrawing the objection (approving instead) lets it through.
        assert!(s.cast(c, id, Decision::Approve, None, 7).unwrap().reached);
        s.begin(a, id, 8).unwrap();
        s.finish(id, 8, done("handed over"), 8);
        assert_eq!(s.handed_over_to, Some(p(9)));
        assert!(s.open(a, upgrade(b"m"), 9).unwrap_err().contains("inert"));
        assert!(s.withdraw(a, 99, 9).unwrap_err().contains("inert"));
    }

    #[test]
    fn a_failed_execution_stays_open_for_retry() {
        let mut s = state(&[p(1)], 1);
        let id = s.open(p(1), Change::Handover { successor: p(9) }, 0).unwrap();
        s.cast(p(1), id, Decision::Approve, None, 1).unwrap();
        s.begin(p(1), id, 2).unwrap();
        assert!(s.begin(p(1), id, 2).unwrap_err().contains("executing"), "one at a time");
        s.finish(id, 2, Err("update_settings: rejected".into()), 3);
        assert_eq!(s.proposals[&id].last_error.as_deref(), Some("update_settings: rejected"));
        assert_eq!(s.handed_over_to, None);
        s.begin(p(1), id, 4).unwrap();
    }

    #[test]
    fn a_lost_execution_does_not_hold_the_governor() {
        let mut s = state(&[p(1)], 1);
        let id = s.open(p(1), Change::Handover { successor: p(9) }, 0).unwrap();
        s.cast(p(1), id, Decision::Approve, None, 1).unwrap();
        // An attempt that never finishes (a trap after an await)...
        s.begin(p(1), id, 10).unwrap();
        assert!(s.begin(p(1), id, 10 + STUCK_NS - 1).unwrap_err().contains("executing"));
        // ...stops holding its claim after STUCK_NS.
        let later = 10 + STUCK_NS;
        s.begin(p(1), id, later).unwrap();
        // If the lost attempt does come back, it records nothing.
        s.finish(id, 10, done("late"), later + 1);
        assert!(s.log.is_empty());
        assert!(s.proposals[&id].executing(later + 1));
        s.finish(id, later, done("handed over"), later + 2);
        assert_eq!(s.handed_over_to, Some(p(9)));
    }

    #[test]
    fn a_failed_policy_change_is_not_logged_as_executed() {
        let mut s = state(&[p(1)], 1);
        let id = s.open(p(1), Change::Policy { approvers: vec![p(1), p(2)], threshold: 2 }, 0).unwrap();
        s.cast(p(1), id, Decision::Approve, None, 1).unwrap();
        s.begin(p(1), id, 2).unwrap();
        s.finish(id, 2, Err("refused".into()), 3);
        assert_eq!(s.policy.threshold, 1);
        assert!(s.log.is_empty());
    }

    #[test]
    fn withdraw_is_the_proposers() {
        let mut s = state(&[p(1), p(2)], 1);
        let id = s.open(p(1), upgrade(b"m"), 0).unwrap();
        assert!(s.withdraw(p(2), id, 1).is_err());
        s.withdraw(p(1), id, 1).unwrap();
        assert!(s.proposals.is_empty());
        assert_eq!(s.log[0].outcome, "withdrawn");
    }

    #[test]
    fn a_proposal_turned_down_can_be_withdrawn_by_any_approver() {
        // 2 of 3: one approver fills every slot with modules nobody can stage.
        let (a, b, c) = (p(1), p(2), p(3));
        let mut s = state(&[a, b, c], 2);
        let junk = |n: u8| Change::Upgrade { commit: "ab".repeat(20), module_sha256: hex::encode([n; 32]), arg: vec![], running: None };
        let ids: Vec<u64> = (0..MAX_OPEN_EACH as u8).map(|n| s.open(a, junk(n), 0).unwrap()).collect();
        assert!(s.open(a, junk(9), 0).unwrap_err().contains("of yours"));
        let id = ids[0];
        // Approving waits for the module; turning it down does not.
        assert!(s.cast(b, id, Decision::Approve, None, 1).unwrap_err().contains("stage"));
        s.cast(b, id, Decision::Reject, None, 1).unwrap();
        // One rejection of three leaves two who could still reach 2.
        assert!(s.withdraw(b, id, 2).unwrap_err().contains("turned down"));
        s.cast(c, id, Decision::Object, Some("no such build".into()), 2).unwrap();
        assert!(s.withdraw(p(4), id, 3).unwrap_err().contains("approver"));
        s.withdraw(b, id, 3).unwrap();
        assert_eq!(s.log[0].outcome, "withdrawn");
        s.open(b, Change::Policy { approvers: vec![b, c], threshold: 2 }, 4).unwrap();
    }

    /// The wedge of the 2026-12-05 review: one approver short of K fills
    /// what they can, and the others still open, pass and execute the
    /// policy that drops them.
    #[test]
    fn one_approver_cannot_hold_every_slot() {
        let (a, b, c) = (p(1), p(2), p(3));
        let mut s = state(&[a, b, c], 2);
        while s.open(a, upgrade(b"junk"), 0).is_ok() {}
        assert_eq!(s.proposals.len(), MAX_OPEN_EACH);
        let id = s.open(b, Change::Policy { approvers: vec![b, c], threshold: 2 }, 1).unwrap();
        s.cast(b, id, Decision::Approve, None, 2).unwrap();
        assert!(s.cast(c, id, Decision::Approve, None, 3).unwrap().reached);
        s.begin(c, id, 4).unwrap();
        s.finish(id, 4, Ok(Executed { note: "policy".into(), policy: Some(policy_of(&[b, c], 2).unwrap()) }), 5);
        assert!(s.open(a, upgrade(b"m"), 6).unwrap_err().contains("approver"));
        // What the dropped approver left open, the two turn down and clear.
        let left: Vec<u64> = s.proposals.keys().copied().collect();
        for id in left {
            s.cast(b, id, Decision::Reject, None, 7).unwrap();
            s.withdraw(c, id, 8).unwrap();
        }
        assert!(s.proposals.is_empty());
    }

    /// Every approver can hold their own, and the heap's cap is exactly that.
    #[test]
    fn the_cap_is_every_approvers_own() {
        let all: Vec<Principal> = (1..=MAX_APPROVERS as u8).map(p).collect();
        let mut s = state(&all, 1);
        for who in &all {
            for _ in 0..MAX_OPEN_EACH {
                s.open(*who, Change::Handover { successor: p(99) }, 0).unwrap();
            }
        }
        assert_eq!(s.proposals.len(), MAX_OPEN);
    }

    #[test]
    fn staging_keeps_a_running_hash() {
        let mut s = state(&[p(1)], 1);
        let module: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
        let id = s.open(p(1), upgrade(&module), 0).unwrap();
        let mut off = 0;
        for chunk in module.chunks(1500) {
            let st = s.stage(p(1), id, off, chunk, 0).unwrap();
            off += chunk.len() as u64;
            assert_eq!(st.staged_sha256, hex::encode(Sha256::digest(&module[..off as usize])));
        }
        assert!(s.view(&s.proposals[&id]).ready);
    }

    #[test]
    fn the_log_is_paged() {
        let mut s = state(&[p(1)], 1);
        for _ in 0..250 {
            let id = s.open(p(1), Change::Handover { successor: p(9) }, 0).unwrap();
            s.withdraw(p(1), id, 1).unwrap();
        }
        let page = s.log_page(0, 1000);
        assert_eq!((page.entries.len(), page.next, page.total), (LOG_PAGE_ENTRIES, Some(100), 250));
        let page = s.log_page(200, 1000);
        assert_eq!((page.entries.len(), page.next), (50, None));
        assert_eq!(page.entries[0].id, 201);
        assert!(s.log_page(250, 10).entries.is_empty());
        assert!(s.log_page(999, 10).next.is_none());
        // Large install arguments end a page early, but never at zero entries.
        let big = Change::Upgrade { commit: "ab".repeat(20), module_sha256: "00".repeat(32), arg: vec![0; MAX_ARG_BYTES], running: None };
        for _ in 0..40 {
            let id = s.open(p(1), big.clone(), 0).unwrap();
            s.withdraw(p(1), id, 1).unwrap();
        }
        let page = s.log_page(250, 100);
        assert!(page.entries.len() < 40 && !page.entries.is_empty());
        assert_eq!(page.next, Some(250 + page.entries.len() as u64));
    }

    #[test]
    fn open_proposals_are_paged_by_id_and_by_weight() {
        let approvers: Vec<Principal> = (1..=MAX_APPROVERS as u8).map(p).collect();
        let mut s = state(&approvers, 1);
        let big = Change::Upgrade { commit: "ab".repeat(20), module_sha256: "00".repeat(32), arg: vec![0; MAX_ARG_BYTES], running: None };
        for a in &approvers {
            for _ in 0..MAX_OPEN_EACH {
                s.open(*a, big.clone(), 0).unwrap();
            }
        }
        assert_eq!(s.proposals.len(), MAX_OPEN);
        // Together they are over a reply; each page is under one.
        let mut from = 0;
        let mut ids = Vec::new();
        let mut pages = 0;
        loop {
            let page = s.views_page(from, 1000);
            assert!(!page.proposals.is_empty());
            assert!(page.proposals.iter().map(view_size).sum::<usize>() <= PROPOSAL_PAGE_BYTES);
            assert_eq!(page.total, MAX_OPEN as u64);
            ids.extend(page.proposals.iter().map(|v| v.id));
            pages += 1;
            match page.next {
                Some(n) => from = n,
                None => break,
            }
        }
        assert!(pages > 1);
        assert_eq!(ids, s.proposals.keys().copied().collect::<Vec<_>>());
        // A proposal closed between two pages moves no other out of the next.
        let first = s.views_page(0, 3);
        assert_eq!((first.proposals.len(), first.next), (3, Some(ids[3])));
        s.withdraw(p(1), ids[0], 1).unwrap();
        assert_eq!(s.views_page(ids[3], 2).proposals.iter().map(|v| v.id).collect::<Vec<_>>(), ids[3..5]);
        // Past the last id there is nothing, and a count of none is one.
        assert!(s.views_page(u64::MAX, 10).proposals.is_empty());
        assert_eq!(s.views_page(0, 0).proposals.len(), 1);
    }

    #[test]
    fn open_proposals_are_capped_for_each_proposer() {
        let mut s = state(&[p(1), p(2)], 2);
        for _ in 0..MAX_OPEN_EACH {
            s.open(p(1), upgrade(b"m"), 0).unwrap();
        }
        assert!(s.open(p(1), upgrade(b"m"), 0).unwrap_err().contains("of yours"));
        s.open(p(2), upgrade(b"m"), 0).unwrap();
    }

    fn arg_of(id: u64) -> Vec<u8> {
        candid::encode_one(id).unwrap()
    }

    #[test]
    fn a_signed_message_is_taken_from_those_it_could_be_for() {
        let mut s = state(&[p(1), p(2)], 2);
        let stranger = p(9);
        let small = arg_of(1);
        for m in ["propose", "stage", "vote", "execute", "withdraw", "review"] {
            assert_eq!(s.takes(m, p(1), &small, 0), Ok(()), "{m}");
            assert!(s.takes(m, stranger, &small, 0).unwrap_err().contains("only an approver"), "{m}");
            assert!(s.takes(m, Principal::anonymous(), &small, 0).is_err(), "{m}");
        }
        // Each call weighs what its method needs and no more.
        let weighs = |n: usize| vec![0u8; n];
        assert_eq!(s.takes("stage", p(1), &weighs(CHUNK_BYTES + 100), 0), Ok(()));
        assert!(s.takes("stage", p(1), &weighs(2 << 20), 0).unwrap_err().contains("carries at most"));
        assert_eq!(s.takes("propose", p(1), &weighs(MAX_ARG_BYTES), 0), Ok(()));
        assert!(s.takes("propose", p(1), &weighs(CHUNK_BYTES), 0).is_err());
        assert!(s.takes("vote", p(1), &weighs(MAX_VOTE_ARG_BYTES + 1), 0).is_err());
        for m in ["execute", "withdraw", "review"] {
            assert!(s.takes(m, p(1), &weighs(MAX_SMALL_ARG_BYTES + 1), 0).unwrap_err().contains("at most 64"), "{m}");
        }
        // A read is no one's as an update, an approver's either.
        for m in ["info", "proposals", "log", "cycle_balance", "no_such"] {
            assert!(s.takes(m, p(1), &small, 0).unwrap_err().contains("no such call"), "{m}");
        }
        // A proposer the policy has since dropped still withdraws their
        // own, by its id, and nothing else.
        let id = s.open(p(2), upgrade(b"m"), 0).unwrap();
        let other = s.open(p(1), upgrade(b"m"), 0).unwrap();
        s.policy = policy_of(&[p(1)], 1).unwrap();
        assert_eq!(s.takes("withdraw", p(2), &arg_of(id), 0), Ok(()));
        assert!(s.takes("withdraw", p(2), &arg_of(other), 0).is_err());
        assert!(s.takes("withdraw", p(2), &arg_of(999), 0).is_err());
        assert!(s.takes("withdraw", p(2), b"junk", 0).is_err());
        assert!(s.takes("vote", p(2), &small, 0).is_err());
        assert_eq!(s.withdraw(p(2), id, 0), Ok(()));
        assert!(s.takes("withdraw", p(2), &arg_of(id), 0).is_err());
    }

    /// The filter as the canister runs it: the rules, the governor's own
    /// reading, and an argument the method can read.
    #[test]
    fn the_filter_reads_the_argument_before_anyone_pays() {
        let s = state(&[p(1)], 1);
        let f = Ingress { state: &s, now_ns: 0 };
        let take = |m: &str, who: Principal, arg: &[u8]| ingress::take(&f, m, &who, arg);
        assert_eq!(take("propose", p(1), &candid::encode_one(upgrade(b"m")).unwrap()), Ok(()));
        assert_eq!(take("stage", p(1), &candid::encode_args((1u64, 0u64, vec![7u8; 10])).unwrap()), Ok(()));
        assert_eq!(take("vote", p(1), &candid::encode_args((1u64, Decision::Approve, None::<String>)).unwrap()), Ok(()));
        for m in ["execute", "withdraw", "review"] {
            assert_eq!(take(m, p(1), &arg_of(1)), Ok(()), "{m}");
        }
        // Bytes a method could not read would be paid for and counted by
        // no one: an approver's too.
        for m in ["propose", "stage", "vote", "execute", "withdraw", "review"] {
            assert!(take(m, p(1), &[0u8; 40]).unwrap_err().contains("not this call's"), "{m}");
            assert!(take(m, p(1), &arg_of(1)[..5]).is_err(), "{m}");
        }
        assert!(take("stage", p(1), &arg_of(1)).unwrap_err().contains("not this call's"));
        // A read sent as an update is refused from everyone.
        for m in ["info", "proposals", "log", "cycle_balance"] {
            for who in [p(1), p(9), Principal::anonymous()] {
                assert!(take(m, who, &candid::encode_args(()).unwrap()).unwrap_err().contains("not an operator"), "{m}");
            }
        }
        assert!(take("no_such", p(1), b"").unwrap_err().contains("no such call"));
    }

    /// The drain of the 2026-12-05 review, from an approver's side: what
    /// one may send in a day ends, and starts again the next day.
    #[test]
    fn an_approver_sends_a_days_allowance_and_no_more() {
        let mut s = state(&[p(1), p(2)], 2);
        let small = arg_of(1);
        for _ in 0..CALLS_A_DAY {
            s.enter("review", p(1), &small, 5).unwrap();
        }
        assert!(s.enter("review", p(1), &small, 6).unwrap_err().contains("calls today"));
        assert!(s.takes("vote", p(1), &small, 6).is_err(), "the filter says the same");
        assert_eq!(s.enter("review", p(2), &small, 6), Ok(()), "each approver has their own");
        assert_eq!(s.enter("review", p(1), &small, DAY_NS), Ok(()), "and a new day");
        assert_eq!(s.used.len(), 1, "yesterday's counts are gone");

        // Bytes: the largest module once, and then no more of it.
        let mut s = state(&[p(1)], 1);
        let chunk = vec![0u8; CHUNK_BYTES];
        let mut sent = 0;
        while s.enter("stage", p(1), &chunk, 0).is_ok() {
            sent += chunk.len() as u64;
        }
        assert!(sent >= MAX_MODULE_BYTES as u64 && sent <= BYTES_A_DAY);
        assert!(s.takes("stage", p(1), &chunk, 0).unwrap_err().contains("bytes today"));
        assert_eq!(s.takes("vote", p(1), &small, 0), Ok(()), "a ballot still fits");
        // A stranger's refused call is counted for no one.
        assert!(s.enter("review", p(9), &small, 0).is_err());
        assert!(!s.used.contains_key(&p(9)));
    }

    #[test]
    fn executions_are_counted_by_the_day() {
        let (a, b) = (p(1), p(2));
        let mut s = state(&[a, b], 1);
        let id = s.open(a, Change::Handover { successor: p(9) }, 0).unwrap();
        s.cast(a, id, Decision::Approve, None, 1).unwrap();
        assert!(s.begin(p(9), id, 2).unwrap_err().contains("approver"));
        for n in 0..RUNS_A_DAY as u64 {
            s.begin(a, id, 10 + n).unwrap();
            s.finish(id, 10 + n, Err("update_settings: rejected".into()), 10 + n);
        }
        assert!(s.begin(a, id, 100).unwrap_err().contains("executions today"));
        // Another approver can, and so can the first tomorrow.
        s.begin(b, id, 101).unwrap();
        s.finish(id, 101, Err("again".into()), 102);
        s.begin(a, id, DAY_NS).unwrap();
    }

    #[test]
    fn the_call_after_an_upgrade_is_a_method_name() {
        let args = |name: &str| InitArgs { target: p(101), approvers: vec![p(1)], threshold: 1, after_upgrade: Some(name.into()) };
        let s = State::new(p(100), args("registry_publish_canister")).unwrap();
        assert_eq!(s.after_upgrade(), Some("registry_publish_canister"));
        assert_eq!(s.info().after_upgrade.as_deref(), Some("registry_publish_canister"));
        assert!(State::new(p(100), args("")).is_err());
        assert!(State::new(p(100), args("a b")).is_err());
        assert!(State::new(p(100), args(&"m".repeat(MAX_METHOD_NAME_BYTES + 1))).is_err());
        assert!(State::new(p(101), args("ok")).err().unwrap().contains("govern itself"));
    }

    /// What the filter refuses, the method refuses: every answer of the
    /// method's to a caller the filter turned away is a refusal.
    #[test]
    fn the_filter_refuses_nothing_a_method_would_take() {
        let mut s = state(&[p(1), p(2)], 1);
        let id = s.open(p(2), Change::Handover { successor: p(9) }, 0).unwrap();
        let open = s.open(p(2), upgrade(b"m"), 0).unwrap();
        for who in [p(1), p(2), p(9), Principal::anonymous()] {
            if s.takes("propose", who, &arg_of(open), 1).is_err() {
                assert!(s.open(who, upgrade(b"m"), 1).is_err());
                assert!(s.stage(who, open, 0, b"m", 1).is_err());
                assert!(s.cast(who, open, Decision::Reject, None, 1).is_err());
                assert!(s.review(who, open).is_err());
                assert!(s.begin(who, open, 1).is_err());
            }
            if s.takes("withdraw", who, &arg_of(open), 1).is_err() {
                assert!(s.withdraw(who, open, 1).is_err());
            }
        }
        // An inert governor takes no change, from an approver either.
        s.cast(p(1), id, Decision::Approve, None, 1).unwrap();
        s.begin(p(1), id, 2).unwrap();
        s.finish(id, 2, done("handed over"), 2);
        for m in ["propose", "stage", "vote", "execute", "withdraw", "review"] {
            assert!(s.takes(m, p(1), &arg_of(open), 3).unwrap_err().contains("inert"), "{m}");
            assert!(s.takes(m, p(2), &arg_of(open), 3).unwrap_err().contains("inert"), "{m}");
            assert!(s.enter(m, p(1), &arg_of(open), 3).unwrap_err().contains("inert"), "{m}");
        }
        assert!(s.open(p(1), upgrade(b"m"), 3).unwrap_err().contains("inert"));
        assert!(s.stage(p(1), open, 0, b"m", 3).unwrap_err().contains("inert"));
        assert!(s.cast(p(1), open, Decision::Reject, None, 3).unwrap_err().contains("inert"));
        assert!(s.withdraw(p(2), open, 3).unwrap_err().contains("inert"));
        assert!(s.begin(p(1), open, 3).unwrap_err().contains("inert"));
    }
}
