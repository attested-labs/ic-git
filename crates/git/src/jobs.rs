//! The git side of deploying (docs/CANISTER_SPLIT.md, section 3): the job
//! builder, which proves each configured leg's artifact out of a commit.
//! The configs are the authority's (phase 3, step 6); this side reads its
//! mirror of them. The authority (deploy.rs) queues and runs what this
//! builds, refuses a job whose configs are not its own, and reads nothing
//! here while it does.

use crate::gitproof;
use crate::store::{self, Oid, StoredObject};
use ic_git_types::deploy::{DeployConfig, EvmDeployConfig, Job};
use ic_git_types::git_side::{DeployConfigs, Deploys, Release, Retry};
use ic_git_types::proof::{plain, Artifact};
use ic_git_types::wire::MAX_JOB_BYTES;

/// The repo's wasm deploy config, from the mirror of the authority's
/// (phase 3, step 6: the authority owns the configs).
pub fn get_config(repo: &str) -> Option<DeployConfig> {
    crate::mirror::deploy_configs(repo).wasm
}

/// The repo's EVM deploy config, likewise.
pub fn get_evm_config(repo: &str) -> Option<EvmDeployConfig> {
    crate::mirror::deploy_configs(repo).evm
}

/// The git side of a job: the repo's deploy configs, as mirrored, and each
/// leg's artifact proved out of `commit`.
pub fn resolve(repo: &str, commit: &Oid) -> Job {
    resolve_with(&crate::mirror::deploy_configs(repo), commit)
}

/// What a job for `commit` under `configs` carries, before anything is
/// proved: each configured leg's artifact measured (`gitproof::measure`),
/// with objects read through `get` and the work metered by `work`, or why
/// the leg carries none; and the most bytes the job comes to, legs and
/// all. A leg whose artifact would take the job past what crosses to the
/// authority (`wire::MAX_JOB_BYTES`, the most the governor takes for a
/// module) carries none: it is not read, proved or carried, and says so.
/// Until 2026-12 it was proved and encoded whole, kept in the outbox, and
/// refused by the authority at its first piece.
///
/// What a leg says in place of an artifact crosses too, and is counted:
/// the plan starts from the job with every leg carrying its message (why
/// its path does not resolve, or that its artifact does not fit), and
/// then lets each leg in turn carry its artifact in place of its message
/// if the job still crosses with it. Until 2026-12 every message was
/// counted as empty, and an artifact near the cap beside a leg that
/// failed made a job past what crosses, which the authority refused
/// whole. `Err` when `work` stops the measurement.
struct Plan {
    wasm: Option<Result<u64, String>>,
    evm: Option<Result<u64, String>>,
    bytes: u64,
}

fn plan(configs: &DeployConfigs, commit: &Oid, get: impl Fn(&Oid) -> Option<StoredObject>, work: &mut store::Work) -> Result<Plan, String> {
    let mut measured = |path: &str| -> Result<Result<u64, String>, String> {
        Ok(gitproof::measure(&get, commit, &plain(path), work)?.map_err(|e| format!("resolve {path}: {e}")))
    };
    let wasm = configs.wasm.as_ref().map(|c| measured(&c.source_path)).transpose()?;
    let evm = configs.evm.as_ref().map(|c| measured(&c.source_path)).transpose()?;
    // Each leg: its artifact's size if it has one, and what it says if
    // it carries none.
    let leg = |path: &str, measured: Result<u64, String>| match measured {
        Ok(artifact) => (
            Some(artifact),
            format!("resolve {path}: the artifact and its proof come to {artifact} bytes; a job carries at most {MAX_JOB_BYTES} to the authority"),
        ),
        Err(e) => (None, e),
    };
    let wasm = configs.wasm.as_ref().zip(wasm).map(|(c, m)| leg(&c.source_path, m));
    let evm = configs.evm.as_ref().zip(evm).map(|(c, m)| leg(&c.source_path, m));
    // The job with every leg carrying its message: candid's framing, the
    // configs, and each message.
    let said = Job {
        wasm: configs.wasm.clone().zip(wasm.as_ref()).map(|(c, (_, said))| (c, Err(said.clone()))),
        evm: configs.evm.clone().zip(evm.as_ref()).map(|(c, (_, said))| (c, Err(said.clone()))),
    };
    let mut bytes = candid::encode_one(&said).map_or(0, |b| b.len() as u64);
    // Then each leg, in turn, carries its artifact in place of its
    // message, if the job still crosses with it. The message's length
    // stays counted, a byte or two.
    let mut carry = |leg: Option<(Option<u64>, String)>| {
        leg.map(|(artifact, said)| {
            let Some(artifact) = artifact else {
                return Err(said);
            };
            let with = bytes.saturating_sub(said.len() as u64).saturating_add(artifact);
            if with > MAX_JOB_BYTES as u64 {
                return Err(said);
            }
            bytes = with;
            Ok(artifact)
        })
    };
    let wasm = carry(wasm);
    let evm = carry(evm);
    Ok(Plan { wasm, evm, bytes })
}

/// The most bytes the job for `commit` comes to under the repo's configs
/// as mirrored, with objects read through `get`: what a push that moves
/// the deploy branch to `commit` is charged for carrying
/// (`Cover::charge_job`). None for a repo with nothing configured.
/// Measuring it is part of the push's read (receive::prepare): `work` is
/// its meter, and `Err` is the meter stopping it.
pub fn carried_bytes(repo: &str, commit: &Oid, get: impl Fn(&Oid) -> Option<StoredObject>, work: &mut store::Work) -> Result<u64, String> {
    let configs = crate::mirror::deploy_configs(repo);
    if configs.wasm.is_none() && configs.evm.is_none() {
        return Ok(0);
    }
    Ok(plan(&configs, commit, get, work)?.bytes)
}

/// A job for `commit` under `configs`: for `resolve`, and for the
/// authority's post_upgrade, which rebuilds a legacy job from its own
/// configs before the mirror is filled. Each leg's artifact is proved if
/// the plan carries it (`plan`).
pub fn resolve_with(configs: &DeployConfigs, commit: &Oid) -> Job {
    // Nothing here refuses the work. An object that does not inflate
    // stops the plan, and each leg says so.
    let plan = plan(configs, commit, store::get_object_stored, &mut |_| Ok(())).unwrap_or_else(|e| Plan {
        wasm: configs.wasm.as_ref().map(|_| Err(e.clone())),
        evm: configs.evm.as_ref().map(|_| Err(e.clone())),
        bytes: 0,
    });
    let artifact = |path: &str, planned: Option<Result<u64, String>>| {
        planned.unwrap_or_else(|| Err(format!("resolve {path}: not planned")))?;
        gitproof::prove(commit, &plain(path))
            .map(|(blob, proof)| Artifact { blob, proof })
            .map_err(|e| format!("resolve {path}: {e}"))
    };
    Job {
        wasm: configs.wasm.clone().map(|c| {
            let a = artifact(&c.source_path, plan.wasm);
            (c, a)
        }),
        evm: configs.evm.clone().map(|c| {
            let a = artifact(&c.source_path, plan.evm);
            (c, a)
        }),
    }
}

/// Hand the authority a commit's deploy job (docs/CANISTER_SPLIT.md,
/// section 4: submit_job), through the outbox. The job is built from this
/// side's state, unless one for the commit still waits in the outbox; the
/// authority drops a job it has queued, or whose commit the app already
/// runs.
pub async fn submit(repo: &str, commit: &Oid) {
    let hex = store::oid_hex(commit);
    if crate::outbox::job_waiting(repo, &hex) {
        return;
    }
    send(repo, hex, resolve(repo, commit)).await;
}

async fn send(repo: &str, commit: String, job: Job) {
    crate::outbox::send(crate::outbox::Outgoing::SubmitJob { repo: repo.to_string(), commit, job }).await;
}

/// After anything that can change a votes-gated repo's newest approved
/// commit -- a write of the approved-set mirror (a ballot, the threshold,
/// the voters, the owner) or a push, which moves the tip the walk starts
/// from: record it as what the site serves (`site::advance`) and, when it
/// moved -- or on a `retry`, when it did not and the app does not run it
/// -- submit its job, so the site and the app follow the same approvals.
/// A ballot retries, so voters can get an app whose deploy failed back in
/// step with the site without first taking the site down; a push does
/// not, or a deploy that keeps failing would be charged again on every
/// push. The retry says what the authority's app runs, as far as its
/// deploys say; when that is the served commit there is nothing to
/// retry, and no job is built. The authority drops the job when the app
/// already runs the commit or a deploy of it is queued or running (phase
/// 3, step 9); a repo with nothing configured to deploy submits nothing.
/// A repo that requires no votes deploys on push, so this does nothing
/// for it.
///
/// `deploys` is what the authority says it takes, on the write this
/// follows (2026-12): no job is built for a commit it would drop, or
/// one of more bytes than it takes (`taken`). What is served moves all
/// the same, and the next ballot the authority takes a job for retries.
/// Until then every ballot on a repo whose deploy kept failing, and
/// every approval given and withdrawn in turn, had a job of up to
/// `MAX_JOB_BYTES` read, proved and carried across to be refused there,
/// for nothing to whoever cast it. A push sends none: it has paid for
/// its job (`Cover::charge_job`).
pub async fn follow_approvals(repo: &str, retry: Option<&Retry>, deploys: Option<&Deploys>) {
    let commit = match crate::site::advance(repo) {
        Some(c) => c,
        None => {
            let Some(retry) = retry.filter(|_| crate::site::gated(repo)) else { return };
            let Ok(served) = crate::site::served_commit(repo) else { return };
            if retry.running.as_deref() == Some(store::oid_hex(&served).as_str()) {
                return;
            }
            served
        }
    };
    let configs = crate::mirror::deploy_configs(repo);
    if configs.wasm.is_none() && configs.evm.is_none() {
        return;
    }
    match deploys.map_or(Taken::Whole, |d| taken(d, &configs, &commit)) {
        Taken::Whole => submit(repo, &commit).await,
        Taken::Not => {}
        // A job past what is paid to carry is not built, and is not
        // dropped in silence either: a job of a few bytes goes in its
        // place, each leg saying why it carries no artifact, so the
        // deploy's status says what to do.
        Taken::Said(why) => {
            let hex = store::oid_hex(&commit);
            if !crate::outbox::job_waiting(repo, &hex) {
                let job = Job { wasm: configs.wasm.map(|c| (c, Err(why.clone()))), evm: configs.evm.map(|c| (c, Err(why.clone()))) };
                send(repo, hex, job).await;
            }
        }
    }
}

/// What `taken` answers: the job whole, none, or one that says why it
/// carries no artifact.
enum Taken {
    Whole,
    Not,
    Said(String),
}

/// Would the authority take `commit`'s job under `configs`, by what it
/// said it takes? Not one for a commit it would drop, none at all when
/// it carries none, and otherwise one of no more bytes than it carries:
/// the job is measured as a push's is (`plan`), which reads the commit
/// and the trees on the way to each artifact and inflates no artifact.
/// A commit that cannot be measured has a job that says so in place of
/// its artifacts, a few bytes.
fn taken(deploys: &Deploys, configs: &DeployConfigs, commit: &Oid) -> Taken {
    if deploys.carries == 0 || deploys.moot.contains(&store::oid_hex(commit)) {
        return Taken::Not;
    }
    match plan(configs, commit, store::get_object_stored, &mut |_| Ok(())) {
        Ok(p) if p.bytes > deploys.carries => {
            let why = format!(
                "{}the deploy job comes to {} bytes, and what is paid or held to have one carried covers {}: deposit, then a ballot asks again, or deploy_now",
                ic_git_types::deploy::NOT_CARRIED, p.bytes, deploys.carries
            );
            // The job that says so is carried too, and paid for.
            let said = Job { wasm: configs.wasm.clone().map(|c| (c, Err(why.clone()))), evm: configs.evm.clone().map(|c| (c, Err(why.clone()))) };
            match candid::encode_one(&said).map_or(u64::MAX, |b| b.len() as u64) <= deploys.carries {
                true => Taken::Said(why),
                false => Taken::Not,
            }
        }
        _ => Taken::Whole,
    }
}

/// Whether a push to the deploy branch should enqueue a deploy: true when
/// either the wasm-to-canister or the EVM target is configured.
pub fn any_config(repo: &str) -> bool {
    get_config(repo).is_some() || get_evm_config(repo).is_some()
}

/// The branch whose pushes trigger deploys: the repo's HEAD symref target
/// (e.g. refs/heads/main). None if the repo does not exist.
pub fn deploy_branch(repo: &str) -> Option<String> {
    store::head_target(repo)
}

/// The commit that would deploy right now: the deploy-branch tip, or with
/// votes required the approved commit the site serves (`site::served_commit`).
/// The one resolution path for it, shared by the explicit-redeploy escape
/// hatch and the registry publisher, so the two cannot disagree about which
/// commit -- or about how to phrase not finding one.
pub fn release_commit(repo: &str) -> Result<Oid, String> {
    crate::site::served_commit(repo).map_err(str::to_string)
}

/// The release commit and its job, for `deploy_now` (phase 3, step 10:
/// `release_job`). The authority checks the job as it checks any.
pub fn release(repo: &str) -> Result<Release, String> {
    let commit = release_commit(repo)?;
    Ok(Release {
        commit: store::oid_hex(&commit),
        job: resolve(repo, &commit),
    })
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::for_authority::Git;
    use crate::{mirror, site, to_authority};
    use futures::executor::block_on;
    use ic_git_types::authority_side::{AuthoritySide, Event, Published};
    use ic_git_types::git_side::GitSide;
    use ic_git_types::side::{ready, Fut, Reply};
    use std::cell::RefCell;
    use std::rc::Rc;

    /// An authority that records the jobs it is handed, and the bytes
    /// they encode to.
    #[derive(Default)]
    struct Recorder {
        jobs: RefCell<Vec<String>>,
        bytes: std::cell::Cell<usize>,
    }

    impl AuthoritySide for Recorder {
        fn charge_push<'a>(&'a self, _repo: &'a str, _charge: ic_git_types::authority_side::PushCharge) -> Fut<'a, Reply<Result<(), String>>> {
            ready(Ok(Ok(())))
        }

        fn submit_job<'a>(&'a self, _seq: u64, repo: &'a str, commit_hex: &'a str, job: Job) -> Fut<'a, Reply<Result<(), String>>> {
            self.jobs.borrow_mut().push(format!("{repo}@{commit_hex}"));
            self.bytes.set(self.bytes.get() + candid::encode_one(&job).unwrap().len());
            ready(Ok(Ok(())))
        }

        fn notify<'a>(&'a self, _seq: u64, _event: Event) -> Fut<'a, Reply<()>> {
            ready(Ok(()))
        }

        fn publish_git_record<'a>(&'a self, _commit_hex: &'a str, _module_sha256_hex: &'a str) -> Fut<'a, Reply<Result<Published, String>>> {
            ready(Ok(Err("not here".into())))
        }
    }

    /// A commit holding `app.wasm`, on top of `parent`, as the repo's new
    /// branch tip.
    fn push(repo: &str, wasm: &[u8], parent: Option<Oid>) -> Oid {
        store::commit_file_for_tests(repo, "app.wasm", wasm, parent)
    }

    /// A job carries no artifact that, with its proof, would come to more
    /// than crosses to the authority (`wire::MAX_JOB_BYTES`): the leg says
    /// so instead, and the artifact is not read, proved or carried. Until
    /// 2026-12 it was proved and encoded whole, kept in the outbox, and
    /// refused by the authority at its first piece. One that fits is
    /// carried as before.
    #[test]
    fn a_job_carries_no_artifact_past_what_crosses() {
        use ic_git_types::wire::MAX_JOB_BYTES;
        let repo = "too-big";
        store::create_repo(repo).unwrap();
        let wasm = DeployConfig { target: "aaaaa-aa".into(), source_path: "app.wasm".into(), mode: Default::default() };
        let configs = DeployConfigs { wasm: Some(wasm), evm: None };
        let small = push(repo, b"\0asm\x01\0\0\0", None);
        assert!(resolve_with(&configs, &small).wasm.unwrap().1.is_ok());
        let big = push(repo, &vec![0u8; MAX_JOB_BYTES], Some(small));
        let e = resolve_with(&configs, &big).wasm.unwrap().1.err().unwrap_or_default();
        assert!(e.contains("app.wasm") && e.contains(&MAX_JOB_BYTES.to_string()), "{e}");
    }

    /// A push that moves the deploy branch is charged for carrying its
    /// tip's job (`carried_bytes`): at least what the job encodes to, and
    /// not much more. A leg past what crosses carries its reason, and is
    /// charged as that; a repo with nothing configured, nothing.
    #[test]
    fn a_push_is_charged_what_its_job_carries() {
        let repo = "carried";
        store::create_repo(repo).unwrap();
        let wasm = DeployConfig { target: "aaaaa-aa".into(), source_path: "app.wasm".into(), mode: Default::default() };
        assert!(mirror::set_deploy_configs(repo, 1, DeployConfigs { wasm: Some(wasm), evm: None }));
        let c = push(repo, &vec![7u8; 100_000], None);
        let carried = carried_bytes(repo, &c, store::get_object_stored, &mut |_| Ok(())).unwrap();
        let encoded = candid::encode_one(resolve(repo, &c)).unwrap().len() as u64;
        assert!(carried >= encoded && carried < encoded + 100, "{carried} for {encoded}");
        let big = push(repo, &vec![0u8; ic_git_types::wire::MAX_JOB_BYTES], Some(c));
        assert!(carried_bytes(repo, &big, store::get_object_stored, &mut |_| Ok(())).unwrap() < 1_000);
        assert_eq!(carried_bytes("follow-none", &c, store::get_object_stored, &mut |_| Ok(())), Ok(0));
    }

    /// A leg that carries no artifact carries why not, and the plan counts
    /// those messages as the job will encode them, before it lets any leg
    /// carry an artifact: an artifact that would fit only if the other
    /// leg's message were empty is not carried. Until 2026-12 the plan
    /// counted every message as empty: an artifact near the cap beside a
    /// leg whose path did not resolve made a job past what crosses, and
    /// the authority refused the whole job (for_git::stage_job).
    #[test]
    fn a_job_counts_what_its_failed_legs_say() {
        use ic_git_types::deploy::EvmDeployConfig;
        use ic_git_types::wire::MAX_JOB_BYTES;
        let repo = "near-cap";
        store::create_repo(repo).unwrap();
        let wasm = DeployConfig { target: "aaaaa-aa".into(), source_path: "app.wasm".into(), mode: Default::default() };
        // A path the commit does not hold, which the leg's message names.
        let evm = EvmDeployConfig { source_path: format!("{}.hex", "x".repeat(20_000)), gas_limit: 1 };
        assert!(mirror::set_deploy_configs(repo, 1, DeployConfigs { wasm: Some(wasm), evm: Some(evm) }));
        let encoded = |c: &Oid| candid::encode_one(resolve(repo, c)).unwrap().len();
        // The wasm leg sized so that, beside the evm leg's message, the
        // job comes to just past what crosses: the commits differ only in
        // the artifact (and the digits of its length).
        let base = push(repo, b"0", None);
        let small = push(repo, &[0u8; 1_000], Some(base));
        let near = MAX_JOB_BYTES - encoded(&small) + 1_000 + 16;
        let c = push(repo, &vec![0u8; near], Some(small));
        let job = resolve(repo, &c);
        let evm = job.evm.as_ref().unwrap().1.as_ref().err().cloned().unwrap_or_default();
        assert!(evm.len() > 20_000, "{evm}");
        let size = candid::encode_one(&job).unwrap().len();
        assert!(size <= MAX_JOB_BYTES, "{size} bytes of job, past {MAX_JOB_BYTES}");
        let wasm = job.wasm.unwrap().1.err().unwrap_or_default();
        assert!(wasm.contains("app.wasm") && wasm.contains(&MAX_JOB_BYTES.to_string()), "{wasm}");
        assert!(carried_bytes(repo, &c, store::get_object_stored, &mut |_| Ok(())).unwrap() >= size as u64);
    }

    /// A write of the approved set the git side takes is followed: the
    /// site moves to the newest approved commit and the commit's job goes
    /// to the authority, whichever way it moved; one that moves nothing
    /// submits nothing unless it asks for the retry (a ballot), and then
    /// the served commit's job; a stale write is not taken, so it moves
    /// nothing. What the authority does with a job it already runs is its
    /// own check.
    #[test]
    fn the_approved_sets_write_is_followed() {
        store::create_repo("follow").unwrap();
        let configured = |seq, wasm: bool| {
            let wasm = wasm.then(|| DeployConfig {
                target: "aaaaa-aa".into(),
                source_path: "app.wasm".into(),
                mode: Default::default(),
            });
            assert!(mirror::set_deploy_configs("follow", seq, DeployConfigs { wasm, evm: None }));
        };
        configured(1, true);
        let authority = Rc::new(Recorder::default());
        to_authority::set_test_side(Some(authority.clone()));
        let git = Git { is_operator: |_| false };
        let set = |seq: u64, approved: Option<Vec<&Oid>>, retry: Option<Option<&Oid>>| {
            let keys = approved.map(|cs| cs.into_iter().map(|c| mirror::commit_key(c.as_slice())).collect());
            let retry = retry.map(|running| Retry {
                running: running.map(store::oid_hex),
            });
            block_on(git.set_approved("follow", seq, keys, retry, None)).unwrap();
        };
        // `retry`: a ballot's ask, with the commit the app runs, or `None`
        // inside when the authority cannot vouch for one.
        let taken = || authority.jobs.borrow().clone();
        let job = |c: &Oid| format!("follow@{}", store::oid_hex(c));

        let c1 = push("follow", b"one", None);
        let c2 = push("follow", b"two", Some(c1));
        // Votes required and nothing approved: nothing served, nothing
        // submitted.
        set(1, Some(vec![]), None);
        assert!(taken().is_empty());
        assert!(site::served_commit("follow").is_err());
        // c1 approved below the tip: served, and its job submitted.
        set(2, Some(vec![&c1]), None);
        assert_eq!(site::served_commit("follow").unwrap(), c1);
        assert_eq!(taken(), vec![job(&c1)]);
        // The same set written again (a member added, say): nothing moved,
        // nothing submitted.
        set(3, Some(vec![&c1]), None);
        assert_eq!(taken().len(), 1);
        // A ballot that changes nothing retries the served commit when the
        // app does not run it (its deploy failed, say): once more when the
        // authority cannot say what runs, and not at all when it runs c1.
        set(4, Some(vec![&c1]), Some(Some(&c2)));
        assert_eq!(taken(), vec![job(&c1), job(&c1)]);
        set(5, Some(vec![&c1]), Some(None));
        assert_eq!(taken().len(), 3);
        set(6, Some(vec![&c1]), Some(Some(&c1)));
        assert_eq!(taken().len(), 3, "the app runs the served commit: nothing to retry");
        // A write older than the newest taken: ignored, so not followed.
        set(3, Some(vec![&c1, &c2]), Some(None));
        assert_eq!(taken().len(), 3);
        assert_eq!(site::served_commit("follow").unwrap(), c1);
        // c2 approved: the site moves up to it, and so does the app.
        set(7, Some(vec![&c1, &c2]), None);
        assert_eq!(taken()[3], job(&c2));
        // c2's approval withdrawn: both roll back to c1.
        set(8, Some(vec![&c1]), None);
        assert_eq!(taken()[4], job(&c1));
        // Nothing approved: nothing served, and a ballot's retry has
        // nothing to retry.
        set(9, Some(vec![]), Some(None));
        assert_eq!(taken().len(), 5);
        assert!(site::served_commit("follow").is_err());
        // Votes no longer required: the tip is served and deploys once,
        // since the held pushes never did; a retry then is a no-op.
        set(10, None, None);
        assert_eq!(taken()[5], job(&c2));
        set(11, None, Some(None));
        assert_eq!(taken().len(), 6);
        // Nothing configured to deploy: the move is recorded, and nothing
        // is submitted.
        configured(2, false);
        set(12, Some(vec![&c1]), Some(None));
        assert_eq!(site::served_commit("follow").unwrap(), c1);
        assert_eq!(taken().len(), 6);
        to_authority::set_test_side(None);
    }

    /// The approved set's write says what the authority takes
    /// (`Deploys`), and no job is built that it would not: none when it
    /// carries none, none of more bytes than it carries, none for a
    /// commit it would drop, whether the served commit moved or a ballot
    /// asks for the retry. What is served moves all the same. Until
    /// 2026-12 each of these built the job and carried it across to be
    /// refused there, and a ballot, which costs its caster nothing,
    /// could ask as often as it liked.
    #[test]
    fn no_job_is_built_that_the_authority_would_not_take() {
        let repo = "taken";
        store::create_repo(repo).unwrap();
        let wasm = DeployConfig { target: "aaaaa-aa".into(), source_path: "app.wasm".into(), mode: Default::default() };
        assert!(mirror::set_deploy_configs(repo, 1, DeployConfigs { wasm: Some(wasm), evm: None }));
        let authority = Rc::new(Recorder::default());
        to_authority::set_test_side(Some(authority.clone()));
        let git = Git { is_operator: |_| false };
        let seq = std::cell::Cell::new(0u64);
        let set = |approved: Vec<&Oid>, retry: bool, carries: u64, moot: Vec<&Oid>| {
            seq.set(seq.get() + 1);
            let keys = approved.into_iter().map(|c| mirror::commit_key(c.as_slice())).collect();
            let retry = retry.then_some(Retry { running: None });
            let deploys = Deploys { carries, moot: moot.into_iter().map(store::oid_hex).collect() };
            block_on(git.set_approved(repo, seq.get(), Some(keys), retry, Some(deploys))).unwrap();
        };
        let sent = || (authority.jobs.borrow().len(), authority.bytes.get());

        let c1 = push(repo, &vec![1u8; 100_000], None);
        let c2 = push(repo, &vec![2u8; 100_000], Some(c1));
        let size = carried_bytes(repo, &c1, store::get_object_stored, &mut |_| Ok(())).unwrap();
        // The served commit moves to c1, and the authority takes no job:
        // none is built, and ballot after ballot's retry builds none.
        set(vec![&c1], false, 0, vec![]);
        assert_eq!(site::served_commit(repo).unwrap(), c1);
        for _ in 0..5 {
            set(vec![&c1], true, 0, vec![]);
        }
        // It carries less than even a few words come to: none either.
        set(vec![&c1], true, 10, vec![]);
        // It would drop a job for c1 (queued there, or what the app runs).
        set(vec![&c1], true, u64::MAX, vec![&c1]);
        assert_eq!(sent(), (0, 0));
        // It carries less than the job comes to: no artifact is read or
        // sent, and a job of a few bytes says why, for the deploy's
        // status.
        set(vec![&c1], true, size - 1, vec![]);
        assert_eq!(sent().0, 1);
        let said = sent().1;
        assert!(said < 1_000, "{said}");
        // It takes the job: built and sent, once a write.
        set(vec![&c1], true, size, vec![]);
        assert_eq!(sent().0, 2);
        assert!((sent().1 - said) as u64 <= size && sent().1 - said > 100_000);
        // The same for a commit the write moves to: not taken, the site
        // moves and no job follows; a later ballot's retry sends it.
        set(vec![&c1, &c2], false, 0, vec![]);
        assert_eq!(site::served_commit(repo).unwrap(), c2);
        set(vec![&c1, &c2], false, u64::MAX, vec![&c2]);
        assert_eq!(sent().0, 2);
        set(vec![&c1, &c2], true, u64::MAX, vec![&c1]);
        let (j1, j2) = (format!("{repo}@{}", store::oid_hex(&c1)), format!("{repo}@{}", store::oid_hex(&c2)));
        assert_eq!(*authority.jobs.borrow(), vec![j1.clone(), j1, j2]);
        to_authority::set_test_side(None);
    }
}
