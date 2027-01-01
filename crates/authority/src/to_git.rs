//! Everything the authority asks of the git side (docs/CANISTER_SPLIT.md,
//! section 4), through one interface (ic_git_types::git_side::GitSide).
//! This crate does not depend on the git side: the canister installs its
//! implementation at init and upgrade, and phase 3 installs one that sends
//! messages instead. The free functions here are what the rest of the
//! authority calls; each is awaited and answers a `Reply` (phase 3, step
//! 8). The mirror writes are made only by mirrors.rs, which numbers them.

use ic_git_types::git_side::{Attested, DeployConfigs, Deploys, DomainSeen, GitSide, RecordKind, Release, Retry, Standing};
pub use ic_git_types::git_side::{Cover, Payer};
pub use ic_git_types::git_side::PushPolicy;
use ic_git_types::oid::Oid;
use ic_git_types::side::Reply;
use std::sync::OnceLock;

static GIT: OnceLock<&'static (dyn GitSide + Sync)> = OnceLock::new();

/// Install the git side. The first installation stands: a canister has one
/// git side for its lifetime.
pub fn install(git: &'static (dyn GitSide + Sync)) {
    let _ = GIT.set(git);
}

/// Tests, here and in the crates that test against this one, run against
/// the real git side without installing it. Its operator rule is this
/// crate's, as the canister's is.
#[cfg(any(test, feature = "testing"))]
static REAL_GIT: ic_git_git::for_authority::Git = ic_git_git::for_authority::Git {
    is_operator: crate::tenancy::is_operator,
};

fn git() -> &'static dyn GitSide {
    if let Some(g) = GIT.get() {
        return *g;
    }
    #[cfg(any(test, feature = "testing"))]
    {
        &REAL_GIT
    }
    #[cfg(not(any(test, feature = "testing")))]
    {
        panic!("the git side is not installed (the canister installs it at init and post_upgrade)")
    }
}

// Tests stand a git side of their own in for the installed one, on this
// thread: one that fails, or loses its answer, on a chosen call, so each
// flow's failure rule can be tested.
#[cfg(any(test, feature = "testing"))]
thread_local! {
    static TEST_SIDE: std::cell::RefCell<Option<std::rc::Rc<dyn GitSide>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(any(test, feature = "testing"))]
pub fn set_test_side(side: Option<std::rc::Rc<dyn GitSide>>) {
    TEST_SIDE.with(|s| *s.borrow_mut() = side);
}

/// The side a call goes to: the test one when a test set it, else the
/// installed one.
macro_rules! via {
    ($call:ident ( $($arg:expr),* )) => {{
        #[cfg(any(test, feature = "testing"))]
        if let Some(side) = TEST_SIDE.with(|s| s.borrow().clone()) {
            return side.$call($($arg),*).await;
        }
        git().$call($($arg),*).await
    }};
}

/// The deploy-config mirror (configs.rs owns the configs).
pub async fn set_deploy_configs(repo: &str, seq: u64, configs: DeployConfigs) -> Reply<()> {
    via!(set_deploy_configs(repo, seq, configs))
}

/// The push-policy mirror. The git side spares operators' tokens by its
/// own rule when the writers change.
pub async fn set_push_policy(repo: &str, seq: u64, policy: PushPolicy) -> Reply<()> {
    via!(set_push_policy(repo, seq, policy))
}

/// A payer's cover: what their balance pays for, by which the git side
/// refuses a push it would not be paid for before taking it in.
pub async fn set_cover(payer: candid::Principal, seq: u64, cover: Cover) -> Reply<()> {
    via!(set_cover(payer, seq, cover))
}

/// The approved-commits mirror. The git side follows the approvals once it
/// has taken the write, and on a `retry` (a ballot's) submits the served
/// commit's job even when nothing moved, unless the retry says the app
/// runs it.
pub async fn set_approved(repo: &str, seq: u64, approved: Option<Vec<String>>, retry: Option<Retry>, deploys: Option<Deploys>) -> Reply<()> {
    via!(set_approved(repo, seq, approved, retry, deploys))
}

/// The site config: the repo is served from `root`. The caller has checked
/// the right to set it; the git side keeps it.
pub async fn set_site(repo: &str, root: String) -> Reply<Result<(), String>> {
    via!(set_site(repo, root))
}

/// The site's own domains, the whole list. The caller has checked the
/// right to name them; the git side checks the names and keeps them.
pub async fn set_site_domains(repo: &str, domains: Vec<String>, proven: Vec<String>, seen: Option<Vec<DomainSeen>>) -> Reply<Result<(), String>> {
    via!(set_site_domains(repo, domains, proven, seen))
}

/// Turn the site's host on, with `cycles` for it, or off. The answer
/// comes with what the git side kept of the cycles.
pub async fn set_site_host(repo: &str, on: bool, cycles: u64) -> Reply<ic_git_types::git_side::Paid<Result<ic_git_types::git_side::SiteHostChange, String>>> {
    via!(set_site_host(repo, on, cycles))
}

/// Every site host, by repo.
pub async fn site_hosts() -> Reply<Vec<ic_git_types::git_side::SiteHostOf>> {
    via!(site_hosts())
}

/// The site hosts of these repos, a page at most, and what each holds.
pub async fn site_host_cycles(repos: Vec<String>) -> Reply<Vec<ic_git_types::git_side::SiteHostOf>> {
    via!(site_host_cycles(repos))
}

/// The site's domains as the git side holds them (`None`: no site). Read
/// before a list's new names are looked up (dns_proof).
pub async fn site_domains(repo: &str) -> Reply<Option<Vec<String>>> {
    via!(site_domains(repo))
}

/// Whose a domain is: its holder, and the nearest held domain above it.
/// Read for each name a list adds, before anything is charged.
pub async fn domain_site(domain: &str) -> Reply<ic_git_types::git_side::DomainSite> {
    via!(domain_site(domain))
}

/// Would a repo of this name be created? The authority asks before it
/// charges the creation fee.
pub async fn check_new_repo(name: &str) -> Reply<Result<String, String>> {
    via!(check_new_repo(name))
}

/// Create the repo, once the authority has reserved the name. Idempotent on
/// the git side, so a lost answer is settled by asking again.
pub async fn create_repo(name: &str) -> Reply<Result<(), String>> {
    via!(create_repo(name))
}

/// Does the git side hold this commit?
pub async fn has_commit(repo: &str, oid: &Oid) -> Reply<bool> {
    via!(has_commit(repo, oid))
}

/// Replace the repo's history (`GitSide::reset_history`).
pub async fn reset_history(repo: &str, commit: &Oid) -> Reply<Result<u64, String>> {
    via!(reset_history(repo, commit))
}

/// Where each commit stands in the repo, by its ballot key.
pub async fn standings(repo: &str, keys: Vec<String>) -> Reply<Vec<Standing>> {
    via!(standings(repo, keys))
}

/// The artifact behind a registry record, with its proof (provenance.rs
/// checks it).
pub async fn record_artifact(repo: &str, kind: RecordKind) -> Reply<Result<Attested, String>> {
    via!(record_artifact(repo, kind))
}

/// The release commit's job, for deploy_now (the queue checks it).
pub async fn release_job(repo: &str) -> Reply<Result<Release, String>> {
    via!(release_job(repo))
}

/// A git side that fails as told, for the tests of each flow's failure
/// rule: the real one, with the next calls it is told to refuse, not
/// deliver, or run and lose the answer of.
#[cfg(test)]
pub(crate) mod flaky {
    use super::*;
    use ic_git_types::git_side::{Paid, SiteHostChange, SiteHostOf};
    use ic_git_types::side::{ready, Failure, Fut};
    use std::cell::{Cell, RefCell};

    /// What the next call of a name does.
    #[derive(Clone, Copy, Debug)]
    pub enum Inject {
        /// The git side answers with a refusal (only `Result`-answering
        /// calls).
        Refuse,
        /// The call never runs.
        NotDelivered,
        /// The call runs, and its answer is lost.
        Lost,
    }

    pub struct Flaky {
        real: ic_git_git::for_authority::Git,
        queue: RefCell<Vec<(&'static str, Inject)>>,
        pub calls: RefCell<Vec<&'static str>>,
        /// The `retry` of each `set_approved`, in order.
        pub retries: RefCell<Vec<Option<Retry>>>,
        /// The `deploys` of each `set_approved`, in order.
        pub deploys: RefCell<Vec<Option<Deploys>>>,
        /// When set, `set_approved` is taken as a git side from before
        /// `deploys` takes it: with no word on what the authority takes.
        pub before_deploys: Cell<bool>,
        /// What happens at this side while the next call of a name is
        /// on its way: another call of the canister, landing first.
        meanwhile: RefCell<Option<(&'static str, Box<dyn FnOnce()>)>>,
        /// When set, `check_new_repo` takes every name, under the label
        /// this gives it: a git side that would hand a new repo any
        /// label, another repo's included.
        pub labels: RefCell<Option<Box<dyn Fn(&str) -> String>>>,
        /// What this side says of site hosts. The real one is not asked:
        /// its hosts are canisters, which a test has none of.
        pub hosts: Hosts,
    }

    /// The site hosts a `Flaky` answers with, whatever a test sets: the
    /// listing, each page, and a turn-on or -off. Left as it starts, it
    /// is a git side from before site hosts.
    #[derive(Default)]
    pub struct Hosts {
        pub list: RefCell<Vec<SiteHostOf>>,
        /// `None`: no `site_host_cycles`, as before 2026-12-22.
        pub pages: RefCell<Option<Vec<SiteHostOf>>>,
        /// Answer each page with the hosts of the repos asked only.
        pub honest_pages: Cell<bool>,
        pub asked: RefCell<Vec<Vec<String>>>,
        pub listed: Cell<u32>,
        /// `None`: no `set_site_host`, as before 2026-12.
        pub change: RefCell<Option<Paid<Result<SiteHostChange, String>>>>,
        pub changes: RefCell<Vec<(String, bool, u64)>>,
    }

    impl Flaky {
        pub fn new() -> Self {
            Flaky {
                real: ic_git_git::for_authority::Git {
                    is_operator: crate::tenancy::is_operator,
                },
                queue: RefCell::new(Vec::new()),
                calls: RefCell::new(Vec::new()),
                retries: RefCell::new(Vec::new()),
                deploys: RefCell::new(Vec::new()),
                before_deploys: Cell::new(false),
                meanwhile: RefCell::new(None),
                labels: RefCell::new(None),
                hosts: Hosts::default(),
            }
        }

        /// While the next call named `call` is awaited, `what` happens.
        pub fn meanwhile(&self, call: &'static str, what: impl FnOnce() + 'static) {
            *self.meanwhile.borrow_mut() = Some((call, Box::new(what)));
        }

        /// The next call named `call` does `what`.
        pub fn inject(&self, call: &'static str, what: Inject) {
            self.queue.borrow_mut().push((call, what));
        }

        pub fn count(&self, call: &str) -> usize {
            self.calls.borrow().iter().filter(|c| **c == call).count()
        }

        /// Run `real` under what was injected for `call`, if anything.
        fn go<'a, T: 'a>(&'a self, call: &'static str, real: impl FnOnce() -> Fut<'a, Reply<T>> + 'a, refusal: Option<T>) -> Fut<'a, Reply<T>> {
            self.calls.borrow_mut().push(call);
            let meanwhile = self.meanwhile.borrow_mut().take_if(|(c, _)| *c == call);
            if let Some((_, what)) = meanwhile {
                what();
            }
            let next = {
                let mut q = self.queue.borrow_mut();
                q.iter().position(|(c, _)| *c == call).map(|i| q.remove(i).1)
            };
            match next {
                None => real(),
                Some(Inject::Refuse) => ready(Ok(refusal.expect("a call that can refuse"))),
                Some(Inject::NotDelivered) => ready(Err(Failure::NotDelivered("the git side is stopped".into()))),
                Some(Inject::Lost) => Box::pin(async move {
                    let _ = real().await;
                    Err(Failure::Lost("the answer timed out".into()))
                }),
            }
        }
    }

    impl GitSide for Flaky {
        fn set_deploy_configs<'a>(&'a self, repo: &'a str, seq: u64, configs: DeployConfigs) -> Fut<'a, Reply<()>> {
            self.go("set_deploy_configs", move || self.real.set_deploy_configs(repo, seq, configs), None)
        }

        fn set_push_policy<'a>(&'a self, repo: &'a str, seq: u64, policy: PushPolicy) -> Fut<'a, Reply<()>> {
            self.go("set_push_policy", move || self.real.set_push_policy(repo, seq, policy), None)
        }

        fn set_cover<'a>(&'a self, payer: candid::Principal, seq: u64, cover: Cover) -> Fut<'a, Reply<()>> {
            self.go("set_cover", move || self.real.set_cover(payer, seq, cover), None)
        }

        fn set_approved<'a>(&'a self, repo: &'a str, seq: u64, approved: Option<Vec<String>>, retry: Option<Retry>, deploys: Option<Deploys>) -> Fut<'a, Reply<()>> {
            self.retries.borrow_mut().push(retry.clone());
            self.deploys.borrow_mut().push(deploys.clone());
            let deploys = deploys.filter(|_| !self.before_deploys.get());
            self.go("set_approved", move || self.real.set_approved(repo, seq, approved, retry, deploys), None)
        }

        fn set_site<'a>(&'a self, repo: &'a str, root: String) -> Fut<'a, Reply<Result<(), String>>> {
            self.go("set_site", move || self.real.set_site(repo, root), Some(Err("refused by the git side".into())))
        }

        fn set_site_domains<'a>(&'a self, repo: &'a str, domains: Vec<String>, proven: Vec<String>, seen: Option<Vec<DomainSeen>>) -> Fut<'a, Reply<Result<(), String>>> {
            self.go("set_site_domains", move || self.real.set_site_domains(repo, domains, proven, seen), Some(Err("refused by the git side".into())))
        }

        fn site_domains<'a>(&'a self, repo: &'a str) -> Fut<'a, Reply<Option<Vec<String>>>> {
            self.go("site_domains", move || self.real.site_domains(repo), None)
        }

        fn domain_site<'a>(&'a self, domain: &'a str) -> Fut<'a, Reply<ic_git_types::git_side::DomainSite>> {
            self.go("domain_site", move || self.real.domain_site(domain), None)
        }

        fn check_new_repo<'a>(&'a self, name: &'a str) -> Fut<'a, Reply<Result<String, String>>> {
            let label = self.labels.borrow().as_ref().map(|f| f(name));
            let real = move || match label {
                Some(label) => ready(Ok(Ok(label))),
                None => self.real.check_new_repo(name),
            };
            self.go("check_new_repo", real, Some(Err("refused by the git side".into())))
        }

        fn create_repo<'a>(&'a self, name: &'a str) -> Fut<'a, Reply<Result<(), String>>> {
            self.go("create_repo", move || self.real.create_repo(name), Some(Err("refused by the git side".into())))
        }

        fn has_commit<'a>(&'a self, repo: &'a str, oid: &'a Oid) -> Fut<'a, Reply<bool>> {
            self.go("has_commit", move || self.real.has_commit(repo, oid), None)
        }

        fn reset_history<'a>(&'a self, repo: &'a str, commit: &'a Oid) -> Fut<'a, Reply<Result<u64, String>>> {
            self.go("reset_history", move || self.real.reset_history(repo, commit), Some(Err("refused by the git side".into())))
        }

        fn standings<'a>(&'a self, repo: &'a str, keys: Vec<String>) -> Fut<'a, Reply<Vec<Standing>>> {
            self.go("standings", move || self.real.standings(repo, keys), None)
        }

        fn record_artifact<'a>(&'a self, repo: &'a str, kind: RecordKind) -> Fut<'a, Reply<Result<Attested, String>>> {
            self.go("record_artifact", move || self.real.record_artifact(repo, kind), Some(Err("refused by the git side".into())))
        }

        fn release_job<'a>(&'a self, repo: &'a str) -> Fut<'a, Reply<Result<Release, String>>> {
            self.go("release_job", move || self.real.release_job(repo), Some(Err("refused by the git side".into())))
        }

        fn set_site_host<'a>(&'a self, repo: &'a str, on: bool, cycles: u64) -> Fut<'a, Reply<Paid<Result<SiteHostChange, String>>>> {
            let answer = move || {
                self.hosts.changes.borrow_mut().push((repo.to_string(), on, cycles));
                match self.hosts.change.borrow().clone() {
                    Some(change) => ready(Ok(change)),
                    None => ready(Err(Failure::NotDelivered("this git side has no site hosts".into()))),
                }
            };
            self.go("set_site_host", answer, None)
        }

        fn site_hosts<'a>(&'a self) -> Fut<'a, Reply<Vec<SiteHostOf>>> {
            let answer = move || {
                self.hosts.listed.set(self.hosts.listed.get() + 1);
                ready(Ok(self.hosts.list.borrow().clone()))
            };
            self.go("site_hosts", answer, None)
        }

        fn site_host_cycles<'a>(&'a self, repos: Vec<String>) -> Fut<'a, Reply<Vec<SiteHostOf>>> {
            let answer = move || {
                self.hosts.asked.borrow_mut().push(repos.clone());
                match &*self.hosts.pages.borrow() {
                    None => ready(Err(Failure::NotDelivered("no update method site_host_cycles".into()))),
                    Some(p) if self.hosts.honest_pages.get() => ready(Ok(p.iter().filter(|h| repos.contains(&h.repo)).cloned().collect())),
                    Some(p) => ready(Ok(p.clone())),
                }
            };
            self.go("site_host_cycles", answer, None)
        }
    }
}
