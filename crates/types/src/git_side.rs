//! Everything the authority asks of the git side (docs/CANISTER_SPLIT.md,
//! section 4), as one interface. The git crate implements it; the
//! authority crate holds only this trait, so the compiler refuses any other
//! way across. Every call is awaited and answers a `Reply` (side.rs): in one
//! canister a plain function behind a ready future, across the cut a
//! message (phase 3, step 8).
//!
//! The mirrors carry a sequence number, one counter per repo (per payer,
//! for a payer's cover) at the authority: the git side ignores a write older than the newest it holds
//! for that mirror, so a retry that lands after a later write cannot roll
//! the mirror back. A mirror write is the mirror's whole state, so any one
//! of them can be sent again.

use crate::deploy::{DeployConfig, EvmDeployConfig, Job};
use crate::oid::Oid;
use crate::proof::Artifact;
use crate::side::{Fut, Reply};
use candid::{CandidType, Principal};
use serde::{Deserialize, Serialize};

/// Who may push to a repo: its owner and its writers. Operators may too,
/// by each canister's own rule. And who pays for its pushes, so the git
/// side can refuse a push nobody will pay for before it takes the message
/// in (`Payer`, `Cover`).
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct PushPolicy {
    pub writers: Vec<Principal>,
    pub require_signed_push: bool,
    /// Who the repo's pushes are charged to; `None` when nobody is: a
    /// repo with no owner, or an operator's. From 2026-11: an authority
    /// from before it sends none, and every push is taken as before.
    #[serde(default)]
    pub payer: Option<Payer>,
}

/// Who pays for a repo's pushes (`PushPolicy::payer`).
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Payer {
    pub owner: Principal,
    /// Behind on storage rent: the authority refuses every push until a
    /// deposit clears it, and so the git side refuses them first.
    pub delinquent: bool,
}

/// What a payer's balance covers (`GitSide::set_cover`), as the git side
/// holds it to refuse a push nobody will pay for before it pays to take
/// the message in: a canister pays for every ingress message it accepts,
/// by its bytes, and reads a push's pack before the push is charged.
///
/// `cycles` is the balance rounded down to its top four bits
/// (`Cover::rounded`): never more than it, and more than seven eighths of
/// it, so the authority writes a cover again only when the balance moves
/// by about an eighth. `charged` is what the authority has charged the
/// payer for pushes, in all, as of `cycles`. The git side counts what it
/// saw charged the same way, and takes what it saw charged beyond
/// `charged` off `cycles`: those charges came after the cover was taken.
/// The prices are the authority's, so the git side can tell what a push
/// of so many bytes would be charged.
#[derive(CandidType, Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cover {
    pub cycles: u64,
    pub charged: u64,
    pub push_base: u64,
    pub push_per_byte: u64,
}

impl Cover {
    /// The cover of `balance`, after `charged` in push charges, at these
    /// prices.
    pub fn of(balance: u64, charged: u64, push_base: u64, push_per_byte: u64) -> Cover {
        Cover {
            cycles: Cover::rounded(balance),
            charged,
            push_base,
            push_per_byte,
        }
    }

    /// `balance` with every bit after its four highest cleared: never more
    /// than it, and more than seven eighths of it.
    pub fn rounded(balance: u64) -> u64 {
        let bits = u64::BITS - balance.leading_zeros();
        match bits.checked_sub(4) {
            Some(drop) if drop > 0 => (balance >> drop) << drop,
            _ => balance,
        }
    }

    /// What a push of `bytes` is charged at these prices.
    pub fn fee(&self, bytes: u64) -> u64 {
        self.charge(bytes, 0)
    }

    /// What a push of `bytes` whose pack took `read` cycles to read is
    /// charged: the base, and the larger of its bytes' price and its read
    /// (2026-11). A pack of ordinary files and deltas reads for far less
    /// than its bytes cost; a pack that inflates to much more than it
    /// stores (a delta copying a stored base over and over, a file of one
    /// byte repeated) pays for the reading.
    pub fn charge(&self, bytes: u64, read: u64) -> u64 {
        self.push_base.saturating_add(self.push_per_byte.saturating_mul(bytes).max(read))
    }

    /// What a push is charged that also hands the authority a deploy job
    /// of `job` bytes (2026-12): `charge`, and the job's bytes at the
    /// per-byte price, since this side reads, proves and sends every one
    /// of them. A push that moves the deploy branch of a repo with a
    /// deploy config pays for its tip's job, built then, or with votes
    /// required once the tip is approved. Until 2026-12 the job was built
    /// and carried uncharged, so a commit of a few bytes over a large
    /// artifact cost the git canister tens of billions of cycles for a
    /// base fee (an audit high). The job is not stored, so it is no
    /// rent's.
    pub fn charge_job(&self, bytes: u64, read: u64, job: u64) -> u64 {
        self.charge(bytes, read).saturating_add(self.push_per_byte.saturating_mul(job))
    }
}

/// What a canister pays for an instruction of an update, in cycles, on a
/// subnet of 13 nodes (10 cycles for 10 instructions): the price of a
/// push's read (`Cover::charge`). Measured on a local replica (2026-11),
/// a push that ran into the 40 billion instructions of a message cost the
/// canister 40.1 billion cycles. A larger subnet charges more for each,
/// and the read is charged as on 13 nodes.
pub const CYCLES_PER_INSTRUCTION: u64 = 1;

/// The most bytes a push is charged for, as the git side counts them
/// (`receive::billed_bytes`). The authority refuses a charge for more
/// (audit item 7): no push the git side reads comes to it, so a git side
/// that asks for more is not reading pushes. The bytes are the larger of
/// the request's, which a message holds 2 MiB of, and what its pack
/// stores: its objects come to at most 256 MiB inflated
/// (pack::MAX_PACK_INFLATED), each stored deflated, which adds under 200
/// bytes to a MiB of content that does not compress, behind a header and
/// zlib's framing, at most 16 bytes for a small object. A pack of 2 MiB
/// holds at most one object for each 9 bytes of it, an entry's header and
/// the shortest zlib stream, so framing and headers come to under 4 MiB.
/// 8 MiB is left for both (pack.rs tests the sizes: 272.2 MB at most, of
/// the 276.8 here).
pub const MAX_CHARGED_BYTES: u64 = 264 << 20;

/// The most a push's read is charged, in cycles: a message's 40 billion
/// instructions, which no read outlasts. It stops at 30 billion
/// (pack::MAX_READ_INSTRUCTIONS), and a message that runs past 40 traps,
/// its charge undone.
pub const MAX_CHARGED_READ: u64 = 40_000_000_000 * CYCLES_PER_INSTRUCTION;

/// A repo's deploy configs, as the authority holds them (phase 3, step 6):
/// the git side mirrors them to know which paths a job proves.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct DeployConfigs {
    pub wasm: Option<DeployConfig>,
    pub evm: Option<EvmDeployConfig>,
}

/// A ballot's ask, carried on the approved set's write (phase 3, step 9):
/// retry the served commit's deploy, unless the app runs it already.
/// `running` is what the authority's app runs as far as its deploys say:
/// the commit every configured leg last deployed successfully, the wasm
/// leg's into the target configured now; `None` when a leg failed, never
/// ran, or the legs disagree, and then whatever is served is retried.
/// Which commit is served only the git side knows, so it makes the
/// comparison; the authority still checks the job it is handed.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Retry {
    pub running: Option<String>,
}

/// What the authority takes of the repo's deploy jobs now, carried on the
/// approved set's write (2026-12): the git side builds and sends a job
/// only when it would be taken, since building one reads and proves its
/// artifacts and sending one carries up to `wire::MAX_JOB_BYTES` across,
/// and a ballot, which is what most often asks, costs its caster nothing.
/// Until then a job was built on every ballot while the app was behind
/// and whenever the served commit moved, and refused once it was there.
///
/// `carries` is the most bytes of job it takes: none when a job would be
/// refused (the day's jobs are used up, or whoever pays for the repo does
/// not cover a deploy), and otherwise what the repo's pushes paid to
/// carry and no job has used, with what the payer's balance past a
/// deploy pays for; a job past what was paid is charged as it arrives.
/// `moot` is the commits a job for which it would drop: a deploy of each
/// is queued or running, or the app runs it. Only the git side knows
/// which commit is served, so it makes both comparisons; the authority
/// still checks the job it is handed.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Deploys {
    pub carries: u64,
    pub moot: Vec<String>,
}

/// Where a commit with ballots stands in its repo, as the git side sees
/// it (`GitSide::standings`). The authority keeps the ballots; only the
/// git side has the history, so it is asked which of them can still come
/// to anything.
#[derive(CandidType, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// No commit of the repo: no ref reaches it (a branch was deleted),
    /// or it never was one. It cannot be served.
    Gone,
    /// A commit of the repo, off the deploy branch's first parents: on
    /// another branch, or brought in by a merge.
    Held,
    /// On the deploy branch, this many first parents from its tip (the
    /// tip is 0), within the walk the served commit is looked for along;
    /// or, for what a withdrawal falls back to (which a merge can leave off
    /// the tip's first parents, and which comes first), how many approved
    /// commits come before it in the order it falls back in: the served
    /// commit is 0.
    Deploy(u32),
}

/// The most commits one `standings` ask may name. The authority's list is
/// shorter (tenancy.rs); a longer ask is answered `Gone` past here.
pub const MAX_STANDINGS: usize = 1_000;

/// Which registry record the authority asks the git side to resolve
/// (phase 3, step 10: `record_artifact`).
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum RecordKind {
    /// The served site's entrypoint: the site root, or its `index.html`,
    /// in the commit the site serves. Which file that is the git side
    /// says, since it holds the site config.
    Site,
    /// The release commit's EVM artifact at `path`, the source path of the
    /// authority's own EVM deploy config.
    Release { path: String },
}

/// A record's artifact as the git side resolves it: the commit (40 hex
/// digits), the path within it, and the blob with its proof. The authority
/// checks the proof against the commit and the path, requires the commit to
/// be approved when the repo requires votes, and hashes the blob itself.
#[derive(CandidType, Deserialize)]
pub struct Attested {
    pub commit: String,
    pub path: String,
    pub artifact: Artifact,
}

/// `deploy_now`'s job (phase 3, step 10: `release_job`): the release
/// commit (40 hex digits) and its job, built as the push path builds one.
/// The authority runs it as it runs any job: its own configs, its own
/// ballots, and only the bytes the proofs show.
#[derive(CandidType, Deserialize)]
pub struct Release {
    pub commit: String,
    pub job: Job,
}

/// How many domains one site may have, and so how long a list
/// `set_site_domains` takes: both sides refuse a longer one before doing
/// anything with it.
pub const MAX_SITE_DOMAINS: usize = 8;

pub trait GitSide {
    /// Write the deploy-config mirror: the repo's configs as the authority
    /// holds them.
    fn set_deploy_configs<'a>(&'a self, repo: &'a str, seq: u64, configs: DeployConfigs) -> Fut<'a, Reply<()>>;

    /// Write the push-policy mirror. The git side revokes the tokens of
    /// writers the policy drops, sparing operators by its own rule.
    fn set_push_policy<'a>(&'a self, repo: &'a str, seq: u64, policy: PushPolicy) -> Fut<'a, Reply<()>>;

    /// Write a payer's cover: what their balance pays for, by which the
    /// git side refuses a push to any repo they pay for that it would not
    /// be paid for. One counter per payer numbers these writes, as one
    /// per repo numbers the others. From 2026-11: a git side from before
    /// it has no such method, and the write waits for its upgrade.
    fn set_cover<'a>(&'a self, payer: Principal, seq: u64, cover: Cover) -> Fut<'a, Reply<()>>;

    /// Write the approved-commits mirror: the approved commits by ballot
    /// key, or `None` when the repo requires no votes. A write it takes
    /// makes the git side follow the approvals (phase 3, step 9): it
    /// records what the repo now serves and, when that moved -- or on a
    /// `retry`, when it did not and the app does not run it -- submits
    /// the served commit's job. A ballot sends the `Retry`, so voters can
    /// get an app whose deploy failed back in step with the site; the
    /// authority drops a job for a commit the app already runs or a
    /// deploy of which is queued. `deploys` is what the authority takes
    /// now, and no job is built that it would not take; an authority
    /// from before 2026-12 sends none, and is followed as before.
    fn set_approved<'a>(&'a self, repo: &'a str, seq: u64, approved: Option<Vec<String>>, retry: Option<Retry>, deploys: Option<Deploys>) -> Fut<'a, Reply<()>>;

    /// Turn on site serving for the repo from `root` (phase 3, step 12c:
    /// the authority decides who may, the git side holds the config and
    /// serves). The whole config, so a lost answer is settled by asking
    /// again; the git side refuses a repo it does not hold.
    fn set_site<'a>(&'a self, repo: &'a str, root: String) -> Fut<'a, Reply<Result<(), String>>>;

    /// Name the site's own domains (docs/TENANCY.md, "Custom domains"),
    /// replacing what it had: the whole list, so a lost answer is settled
    /// by asking again. The authority decides who may, charges for it, and
    /// proves each name the list adds (its TXT record at
    /// `_ic-git.<domain>` reads the repo's name): `proven` is those names.
    /// The git side refuses a list of more than `MAX_SITE_DOMAINS`, or a
    /// longer `proven`, before it reads anything, and checks each name. It
    /// takes a name the site does not hold only when it is proven, moving
    /// it from the repo that holds it if one does (from one other repo at
    /// a time), and refuses the list otherwise. It serves a request whose
    /// Host is one of them as the site.
    ///
    /// `seen`: whose each name the list adds was (`domain_site`) when the
    /// authority judged that this repo may name it. The git side refuses
    /// the list if any is another's by the time it lands: the proofs are
    /// looked up in between, and another call may have named it, or a
    /// domain above it. `None` for an operator's call, which may name a
    /// domain whoever holds it.
    fn set_site_domains<'a>(&'a self, repo: &'a str, domains: Vec<String>, proven: Vec<String>, seen: Option<Vec<DomainSeen>>) -> Fut<'a, Reply<Result<(), String>>>;

    /// The site's domains as the git side holds them, or `None` for a repo
    /// with no site. Read-only. The authority asks before it looks up the
    /// proof of each name a list adds (docs/TENANCY.md, "Custom domains"):
    /// a name the site holds already keeps its place without one. The git
    /// canister answers it with its public `get_site` query, which every
    /// git canister has had, so the read needs no release of one.
    fn site_domains<'a>(&'a self, repo: &'a str) -> Fut<'a, Reply<Option<Vec<String>>>>;

    /// Whose a domain is, as the git side holds the sites' domains: the
    /// repo that holds it, and the nearest domain above it that a site
    /// holds. Read-only. The authority asks for each name a list adds,
    /// before it charges or looks anything up: a held domain, and a name
    /// under one, are not another account's to name by a DNS proof alone
    /// (docs/TENANCY.md, "Custom domains"). The git canister answers it
    /// with its public `get_domain_site` query; one from before 2026-12
    /// has none, and the list is then refused.
    fn domain_site<'a>(&'a self, domain: &'a str) -> Fut<'a, Reply<DomainSite>>;

    /// Would a repo of this name be created? Returns its label. The
    /// authority asks before it charges the creation fee.
    fn check_new_repo<'a>(&'a self, name: &'a str) -> Fut<'a, Reply<Result<String, String>>>;

    /// Create the repo, once the authority has reserved the name and
    /// recorded its owner. Idempotent: a repo that exists already is `Ok`,
    /// so a lost answer is settled by asking again. Only the authority
    /// creates repos, and it holds the name, so an existing repo of that
    /// name is its own earlier call having landed.
    fn create_repo<'a>(&'a self, name: &'a str) -> Fut<'a, Reply<Result<(), String>>>;

    /// Is this a commit of the repo: a commit object, within reach of one
    /// of the repo's refs? A ballot on anything else is refused. The
    /// objects are one store for every repo, so "held" alone was any
    /// blob or tree, and any other repo's commit.
    fn has_commit<'a>(&'a self, repo: &'a str, oid: &'a Oid) -> Fut<'a, Reply<bool>>;

    /// Replace the repo's history: set its deploy branch to `commit`, a
    /// commit another of its refs reaches, and withdraw the commits only
    /// the old tip reached, which are read by no one from then on. How
    /// many were withdrawn. Who may ask is the authority's to say; the
    /// git side refuses a repo whose site follows votes. Asked again
    /// once done, as after a lost answer, it is `Ok(0)`.
    fn reset_history<'a>(&'a self, repo: &'a str, commit: &'a Oid) -> Fut<'a, Reply<Result<u64, String>>>;

    /// Where each of these commits stands in the repo, in the order asked,
    /// by the key its ballots are stored under (the approved set's keys).
    /// The authority asks when the list of commits it counts ballots for
    /// is full, to choose what leaves it. Read-only.
    fn standings<'a>(&'a self, repo: &'a str, keys: Vec<String>) -> Fut<'a, Reply<Vec<Standing>>>;

    /// The artifact behind a registry record, with its proof (phase 3,
    /// step 10). The git side picks the commit -- the release commit, which
    /// with votes required is the approved commit the site serves -- and,
    /// for the site, the entrypoint; it refuses an entrypoint it would not
    /// serve, or that the record could not cover. Read-only, so a lost
    /// answer is settled by asking again.
    fn record_artifact<'a>(&'a self, repo: &'a str, kind: RecordKind) -> Fut<'a, Reply<Result<Attested, String>>>;

    /// The release commit's job, for `deploy_now` (phase 3, step 10).
    /// Read-only, like `record_artifact`.
    fn release_job<'a>(&'a self, repo: &'a str) -> Fut<'a, Reply<Result<Release, String>>>;

    /// Turn the site's host on or off (docs/LARGE_SITES.md, section 1): a
    /// canister of the site alone, at an origin of its own, which the git
    /// side creates and is the only controller of. On, `cycles` pay for it
    /// (its creation, and what it holds after): over messages they come
    /// with the call, and the git side takes them only once it creates
    /// one. Off, the host's cycles go back to the authority in a call of
    /// their own (`AuthoritySide::site_host_returned`), and it is deleted.
    /// The answer comes with what the git side kept of the cycles sent
    /// (`Paid::kept`): over messages the IC's own count of what did not
    /// come back with the answer, never the git side's word. A side
    /// without site hosts (one from before 2026-12) has no such method.
    fn set_site_host<'a>(&'a self, repo: &'a str, on: bool, cycles: u64) -> Fut<'a, Reply<Paid<Result<SiteHostChange, String>>>> {
        let _ = (repo, on, cycles);
        Box::pin(std::future::ready(Err(crate::side::Failure::NotDelivered("this git side has no site hosts".into()))))
    }

    /// Every site host, by repo. The authority reads it once, to take on
    /// record the hosts made before it kept one (2026-12), and from a git
    /// side that has no `site_host_cycles`.
    fn site_hosts<'a>(&'a self) -> Fut<'a, Reply<Vec<SiteHostOf>>> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }

    /// The site hosts of these repos, at most `SITE_HOST_PAGE` of them,
    /// each with what it holds: what the authority asks, a page at a time,
    /// of the hosts it has on record, to top up the ones under the floor.
    /// A repo with no host is left out. Read-only. A git side from before
    /// 2026-12-22 has no such method.
    fn site_host_cycles<'a>(&'a self, repos: Vec<String>) -> Fut<'a, Reply<Vec<SiteHostOf>>> {
        let _ = repos;
        Box::pin(std::future::ready(Err(crate::side::Failure::NotDelivered("this git side reads no site hosts by name".into()))))
    }
}

/// The answer to a call that carried cycles, and how many of them the
/// callee kept: over messages, what the IC did not refund with the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paid<T> {
    pub answer: T,
    pub kept: u64,
}

/// What `GitSide::set_site_host` did.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SiteHostChange {
    /// The site's host, when turned on.
    pub canister: Option<Principal>,
    /// Of the cycles sent with the call, what the creation took: none when
    /// the site had its host already. The git side's word: the authority
    /// charges by what the IC says was kept (`Paid::kept`).
    pub spent: u64,
    /// The cycles the host held that the authority took in this call
    /// (`AuthoritySide::site_host_returned`), when turned off. The git
    /// side's word, and no credit is made by it: the authority credits
    /// what arrived, as it arrives.
    pub returned: u64,
}

/// Whose a domain is (`GitSide::domain_site`, the git canister's
/// `get_domain_site`).
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DomainSite {
    /// The repo whose site holds the domain, if one does.
    pub repo: Option<String>,
    /// The nearest domain above it that a site holds, and that site's
    /// repo: for `app.example.com`, `example.com` if a site holds it.
    pub under: Option<DomainUnder>,
    /// The sites that hold names under it, each by its repo and the first
    /// such name it holds, in name order and `MAX_DOMAINS_BELOW` at most:
    /// for `example.com`, `app.example.com` and its site if one holds
    /// it. A list of that many may not be all of them. `None` from a git
    /// canister of before 2026-12, which did not say.
    #[serde(default)]
    pub below: Option<Vec<DomainUnder>>,
}

/// The most sites with names under a domain that `DomainSite::below`
/// lists. A list of this many may leave a site out, and whoever judges
/// by it takes it as not all of them (the authority's `may_name` refuses
/// the domain to all but an operator).
pub const MAX_DOMAINS_BELOW: usize = 32;

/// Whose a domain was when the authority judged a list that names it
/// (`GitSide::set_site_domains`).
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DomainSeen {
    pub domain: String,
    pub at: DomainSite,
}

/// A held domain above another, and the repo that holds it.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DomainUnder {
    pub domain: String,
    pub repo: String,
}

/// A site host, as `GitSide::site_hosts` lists it.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SiteHostOf {
    pub repo: String,
    pub canister: Principal,
    /// What it holds, as the IC's `canister_status` tells its controller,
    /// the git side: read so, a host that is frozen, which answers no call
    /// of its own, is still read, and topped up. None when the read failed,
    /// and from a git side before 2026-12, which did not say.
    #[serde(default)]
    pub cycles: Option<u128>,
}

/// The most repos one `GitSide::site_host_cycles` asks about: the git side
/// reads each host's status from the IC, all at once, and answers within
/// one bounded wait.
pub const SITE_HOST_PAGE: usize = 25;

/// The most bytes one `AuthoritySide::charge_copy` charges for: a step of
/// a copy (git site_hosts.rs `COPY_STEP`) and the largest blob a host
/// takes (64 MiB) past it, or the pages of the largest site. The
/// authority refuses a charge for more: no step comes to it.
pub const MAX_COPY_CHARGE_BYTES: u64 = 96 << 20;

/// What a site host is created with, charged to its site's owner: the
/// IC's fee for creating a canister on a 13-node subnet (500 billion), and
/// a trillion for it to hold (docs/LARGE_SITES.md, section 6: a site of
/// the benchmark's size stores for about 0.1 trillion a year).
pub const SITE_HOST_CYCLES: u64 = 1_500_000_000_000;

/// Under this the authority tops a site host up, by `SITE_HOST_TOP_UP`,
/// from its site's owner's balance.
pub const SITE_HOST_FLOOR: u64 = 500_000_000_000;
pub const SITE_HOST_TOP_UP: u64 = 1_000_000_000_000;

#[cfg(test)]
mod tests {
    use super::*;

    /// A cover is never more than the balance and more than seven eighths
    /// of it, up to the cap; at the cap it pays for the largest push.
    #[test]
    fn a_cover_is_the_balance_rounded_down() {
        for x in [0u64, 1, 15, 16, 17, 31, 1_000, 123_456_789, u64::MAX / 3, u64::MAX] {
            let r = Cover::rounded(x);
            assert!(r <= x && (r == x || u128::from(x - r) * 8 < u128::from(x)), "{x} -> {r}");
            assert!(r == 0 || (r >> r.trailing_zeros()) < 16, "{x} -> {r}: four bits");
        }
        assert_eq!(Cover::rounded(0b1011_0111), 0b1011_0000);
        let c = Cover::of(1_000_000_000, 42, 100_000_000, 5_000);
        assert_eq!((c.cycles, c.charged), (Cover::rounded(1_000_000_000), 42));
        assert_eq!(c.fee(10), 100_050_000);
        // A rich balance is covered as it is, rounded: no cap.
        assert!(Cover::of(u64::MAX, 0, 1, 1).cycles > u64::MAX / 8 * 7);
        assert_eq!(Cover::of(u64::MAX, 0, u64::MAX, u64::MAX).fee(1), u64::MAX, "saturates");
    }
}
