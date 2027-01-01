//! The git side's answer to the authority (ic_git_types::git_side): one
//! implementation of the interface, over this crate's store and mirrors.
//! The canister installs it into the authority at init and upgrade. Each
//! call is a plain function behind a future (phase 3, step 8): in one
//! canister nothing is lost, so every reply is `Ok`. One of them,
//! `set_approved`, tells the authority something back on the way (a job,
//! through the outbox), which in one canister is answered at once too.
//!
//! Over messages (phase 3, step 12b) the release job's reply, and a
//! record's artifact with its proof, can be larger than a message, so each
//! goes back as a head (`staged_release`, `staged_record`) and the chunks
//! the head names (`reply_chunk`), kept in heap under a handle while the
//! authority fetches them: the newest `STAGED_REPLIES` of them, since an
//! ask that was never finished is asked again.

use crate::{mirror, store};
use candid::Principal;
use ic_git_types::git_side::{Attested, Cover, DeployConfigs, Deploys, DomainSeen, GitSide, Paid, PushPolicy, RecordKind, Release, Retry, SiteHostChange, SiteHostOf, Standing};
use ic_git_types::oid::Oid;
use ic_git_types::side::{ready, Fut, Reply};
use ic_git_types::wire::{pieces, Staged, MAX_CHUNK, MAX_STAGED_BYTES};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

/// How many staged replies' bodies wait to be fetched.
pub const STAGED_REPLIES: usize = 4;

thread_local! {
    /// Handle -> the whole encoded reply, oldest first. The body is kept
    /// once, and each chunk is cut from it as it is asked for.
    static STAGED: RefCell<VecDeque<(u64, Vec<u8>)>> = const { RefCell::new(VecDeque::new()) };
    static NEXT_HANDLE: Cell<u64> = const { Cell::new(1) };
}

/// A reply as the wire carries it: its head. One that fits in one piece
/// is the head alone; a larger one's body waits under the handle.
fn stage<T: candid::CandidType>(reply: &T) -> Result<Staged, String> {
    let body = candid::encode_one(reply).map_err(|e| format!("the reply does not encode: {e}"))?;
    if body.len() > MAX_STAGED_BYTES {
        return Err(format!("the reply is {} bytes; at most {MAX_STAGED_BYTES} can be carried across", body.len()));
    }
    let more = (pieces(&body).len() - 1) as u32;
    if more == 0 {
        return Ok(Staged { handle: 0, more, head: body });
    }
    let head = body[..MAX_CHUNK].to_vec();
    let handle = NEXT_HANDLE.with(|h| h.replace(h.get() + 1));
    STAGED.with(|s| {
        let mut s = s.borrow_mut();
        while s.len() >= STAGED_REPLIES {
            s.pop_front();
        }
        s.push_back((handle, body));
    });
    Ok(Staged { handle, more, head })
}

/// The release job over messages (`GitSide::release_job`): the head of
/// the encoded `Release`.
pub fn staged_release(repo: &str) -> Result<Staged, String> {
    stage(&crate::jobs::release(repo)?)
}

/// A record's artifact over messages (`GitSide::record_artifact`): the
/// head of the encoded `Attested`.
pub fn staged_record(repo: &str, kind: &RecordKind) -> Result<Staged, String> {
    stage(&crate::attest::record_artifact(repo, kind)?)
}

/// Chunk `index` (1 to the head's `more`) of the staged reply under
/// `handle`. Refused once the body is gone: the authority asks again.
pub fn reply_chunk(handle: u64, index: u32) -> Result<Vec<u8>, String> {
    STAGED.with(|s| {
        let s = s.borrow();
        let (_, body) = s
            .iter()
            .find(|(h, _)| *h == handle)
            .ok_or("the reply's chunks are gone; ask again")?;
        if index == 0 {
            return Err("chunk 0 is the head".into());
        }
        let start = index as usize * MAX_CHUNK;
        if start >= body.len() {
            return Err(format!("no chunk {index}; the reply has {}", pieces(body).len() - 1));
        }
        Ok(body[start..body.len().min(start + MAX_CHUNK)].to_vec())
    })
}

/// For tests: what an upgrade does to the staged replies.
#[cfg(any(test, feature = "testing"))]
pub fn forget_staged_replies() {
    STAGED.with(|s| s.borrow_mut().clear());
}

/// This crate, as the authority sees it. `is_operator` is this side's own
/// operator rule (operators are not mirrored), which spares an operator's
/// push tokens when a push policy drops them as a writer.
pub struct Git {
    pub is_operator: fn(&Principal) -> bool,
}

impl GitSide for Git {
    fn set_deploy_configs<'a>(&'a self, repo: &'a str, seq: u64, configs: DeployConfigs) -> Fut<'a, Reply<()>> {
        if mirror::set_deploy_configs(repo, seq, configs) {
            // A job built under the old configs would be refused.
            crate::outbox::rebuild_jobs(repo, |commit| {
                let oid = ic_git_types::oid::parse_oid(commit).ok()?;
                Some(crate::jobs::resolve(repo, &oid))
            });
        }
        ready(Ok(()))
    }

    fn set_push_policy<'a>(&'a self, repo: &'a str, seq: u64, policy: PushPolicy) -> Fut<'a, Reply<()>> {
        mirror::set_push_policy(repo, seq, policy, self.is_operator);
        ready(Ok(()))
    }

    fn set_cover<'a>(&'a self, payer: Principal, seq: u64, cover: Cover) -> Fut<'a, Reply<()>> {
        mirror::set_cover(&payer, seq, cover);
        ready(Ok(()))
    }

    /// A write that is taken is followed (jobs::follow_approvals): what
    /// the repo serves is recorded, and its job submitted when that moved
    /// or `retry` says to, if `deploys` says the authority would take it.
    /// A stale write changes nothing, so it moves nothing either.
    fn set_approved<'a>(&'a self, repo: &'a str, seq: u64, approved: Option<Vec<String>>, retry: Option<Retry>, deploys: Option<Deploys>) -> Fut<'a, Reply<()>> {
        Box::pin(async move {
            if mirror::set_approved(repo, seq, approved) {
                crate::jobs::follow_approvals(repo, retry.as_ref(), deploys.as_ref()).await;
            }
            Ok(())
        })
    }

    // The three writes the authority asks for are refused while this side
    // is frozen for its move (transfer.rs): the authority refunds a refused
    // creation, and tells the caller why the site config did not change.

    fn set_site<'a>(&'a self, repo: &'a str, root: String) -> Fut<'a, Reply<Result<(), String>>> {
        ready(Ok(crate::transfer::check_unfrozen().and_then(|()| crate::site::set_config(repo, root))))
    }

    fn set_site_domains<'a>(&'a self, repo: &'a str, domains: Vec<String>, proven: Vec<String>, seen: Option<Vec<DomainSeen>>) -> Fut<'a, Reply<Result<(), String>>> {
        ready(Ok(crate::transfer::check_unfrozen().and_then(|()| crate::site::set_domains_as_seen(repo, domains, proven, seen))))
    }

    fn site_domains<'a>(&'a self, repo: &'a str) -> Fut<'a, Reply<Option<Vec<String>>>> {
        ready(Ok(crate::site::get_config(repo).map(|c| c.domains)))
    }

    fn domain_site<'a>(&'a self, domain: &'a str) -> Fut<'a, Reply<ic_git_types::git_side::DomainSite>> {
        ready(Ok(crate::site::domain_site(domain)))
    }

    /// In one canister no cycles come with the call: a host that was
    /// created kept them all, as its owner is charged, and anything else
    /// kept none.
    fn set_site_host<'a>(&'a self, repo: &'a str, on: bool, cycles: u64) -> Fut<'a, Reply<Paid<Result<SiteHostChange, String>>>> {
        Box::pin(async move {
            if let Err(e) = crate::transfer::check_unfrozen() {
                return Ok(Paid { answer: Err(e), kept: 0 });
            }
            if on {
                let had = crate::site_hosts::get(repo).is_some();
                let made = crate::site_hosts::turn_on(repo, cycles).await;
                let spent = if had || made.is_err() { 0 } else { cycles };
                Ok(Paid { answer: made.map(|id| SiteHostChange { canister: Some(id), spent, returned: 0 }), kept: spent })
            } else {
                // Its cycles come to this canister, and from it to the
                // authority in a call of their own (site_hosts::settle).
                let answer = crate::site_hosts::turn_off(repo).await.map(|returned| SiteHostChange { canister: None, spent: 0, returned });
                Ok(Paid { answer, kept: 0 })
            }
        })
    }

    /// Every host, each with what it holds: for an authority from before
    /// 2026-12-22, which tops up from this list, and for the one adoption
    /// of the hosts made before the authority kept a record.
    fn site_hosts<'a>(&'a self) -> Fut<'a, Reply<Vec<SiteHostOf>>> {
        Box::pin(async move { Ok(crate::site_hosts::read(crate::site_hosts::list().into_iter().map(|(repo, h)| (repo, h.canister)).collect()).await) })
    }

    fn site_host_cycles<'a>(&'a self, repos: Vec<String>) -> Fut<'a, Reply<Vec<SiteHostOf>>> {
        Box::pin(async move { Ok(crate::site_hosts::read_page(repos).await) })
    }

    fn check_new_repo<'a>(&'a self, name: &'a str) -> Fut<'a, Reply<Result<String, String>>> {
        ready(Ok(crate::transfer::check_unfrozen().and_then(|()| store::check_new_repo(name))))
    }

    /// Idempotent, as the interface requires: the authority holds the name
    /// (tenancy::create_repo reserves it), so a repo of that name is its own
    /// earlier call having landed.
    fn create_repo<'a>(&'a self, name: &'a str) -> Fut<'a, Reply<Result<(), String>>> {
        if store::repo_exists(name) {
            return ready(Ok(Ok(())));
        }
        ready(Ok(crate::transfer::check_unfrozen().and_then(|()| {
            store::create_repo(name)?;
            // The index at / lists it (certify.rs).
            crate::certify::repos_changed();
            Ok(())
        })))
    }

    fn has_commit<'a>(&'a self, repo: &'a str, oid: &'a Oid) -> Fut<'a, Reply<bool>> {
        ready(Ok(crate::graph::commit_of(repo, oid, crate::graph::COMMIT_OF_WALK)))
    }

    /// The reset (reset.rs), within what one message reads, and then
    /// what a push that moved the deploy branch is followed by: the
    /// site's pages and its host's copy are of the new tip
    /// (`site::advance`). No deploy is begun: the owner asks for one
    /// (`deploy_now`), or pushes.
    fn reset_history<'a>(&'a self, repo: &'a str, commit: &'a Oid) -> Fut<'a, Reply<Result<u64, String>>> {
        let mut within = |_| Ok(());
        let mut meter = crate::pack::Meter::new(&mut within);
        let done = crate::reset::reset(repo, commit, &mut |n| meter.work(n, 0).map_err(|_| crate::reset::TOO_MUCH.to_string()));
        if matches!(&done, Ok(r) if r.old.is_some()) {
            crate::site::advance(repo);
        }
        ready(Ok(done.map(|r| r.withdrawn)))
    }

    fn standings<'a>(&'a self, repo: &'a str, keys: Vec<String>) -> Fut<'a, Reply<Vec<Standing>>> {
        ready(Ok(crate::graph::standings(repo, &keys)))
    }

    fn record_artifact<'a>(&'a self, repo: &'a str, kind: RecordKind) -> Fut<'a, Reply<Result<Attested, String>>> {
        ready(Ok(crate::attest::record_artifact(repo, &kind)))
    }

    fn release_job<'a>(&'a self, repo: &'a str) -> Fut<'a, Reply<Result<Release, String>>> {
        ready(Ok(crate::jobs::release(repo)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store;
    use ic_git_types::deploy::DeployConfig;
    use ic_git_types::git_side::DeployConfigs;
    use ic_git_types::wire::MAX_CHUNK;

    /// A reply's chunks are served under its handle until newer asks
    /// push it out; the head is chunk 0 and not served again; a small
    /// reply stages nothing. The release job and a record's artifact
    /// both go this way.
    #[test]
    fn a_large_reply_is_staged_past_its_head() {
        let repo = "stage-release";
        store::create_repo(repo).unwrap();
        crate::mirror::ungated_for_tests(repo);
        let configs = DeployConfigs {
            wasm: Some(DeployConfig {
                target: "aaaaa-aa".into(),
                source_path: "app.wasm".into(),
                mode: Default::default(),
            }),
            evm: None,
        };
        assert!(crate::mirror::set_deploy_configs(repo, 1, configs));
        let tip = store::commit_file_for_tests(repo, "app.wasm", &vec![1u8; MAX_CHUNK + 100], None);
        store::set_ref(repo, &store::head_target(repo).unwrap(), tip).unwrap();

        let head = staged_release(repo).unwrap();
        assert_eq!(head.more, 1);
        assert_eq!(head.head.len(), MAX_CHUNK);
        assert!(reply_chunk(head.handle, 0).is_err());
        assert!(reply_chunk(head.handle, 2).is_err());
        let mut body = head.head.clone();
        body.extend(reply_chunk(head.handle, 1).unwrap());
        let release: Release = candid::decode_one(&body).unwrap();
        assert_eq!(release.commit, store::oid_hex(&tip));
        let (_, artifact) = release.job.wasm.unwrap();
        assert_eq!(artifact.unwrap().blob.len(), MAX_CHUNK + 100);

        // The record's artifact, the same way: the blob and its proof.
        let head = staged_record(repo, &RecordKind::Release { path: "app.wasm".into() }).unwrap();
        assert_eq!(head.more, 1);
        let mut body = head.head.clone();
        body.extend(reply_chunk(head.handle, 1).unwrap());
        let attested: Attested = candid::decode_one(&body).unwrap();
        assert_eq!(attested.commit, store::oid_hex(&tip));
        assert_eq!(attested.artifact.blob.len(), MAX_CHUNK + 100);
        assert!(staged_record("no-such-repo", &RecordKind::Site).is_err());

        // Newer asks push the oldest out.
        let handles: Vec<u64> = (0..STAGED_REPLIES).map(|_| staged_release(repo).unwrap().handle).collect();
        assert!(reply_chunk(head.handle, 1).is_err(), "pushed out");
        for h in &handles {
            assert!(reply_chunk(*h, 1).is_ok());
        }
        forget_staged_replies();
        assert!(reply_chunk(handles[0], 1).is_err());

        // A reply over what a staged one can carry is not staged: the
        // authority would refuse its head anyway.
        let Err(e) = stage(&vec![0u8; MAX_STAGED_BYTES]) else { panic!("staged") };
        assert!(e.contains("at most"), "{e}");

        let small = store::commit_file_for_tests(repo, "app.wasm", b"small", Some(tip));
        store::set_ref(repo, &store::head_target(repo).unwrap(), small).unwrap();
        let head = staged_release(repo).unwrap();
        assert_eq!((head.handle, head.more), (0, 0));
        let release: Release = candid::decode_one(&head.head).unwrap();
        assert_eq!(release.job.wasm.unwrap().1.unwrap().blob, b"small");
    }
}
