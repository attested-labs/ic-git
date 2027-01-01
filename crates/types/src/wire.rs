//! The boundary as messages (docs/CANISTER_SPLIT.md, phase 3 step 12b):
//! one struct per call across it, the method it is sent to and the reply
//! it gets back, and the transport that carries the encoded bytes.
//!
//! Each side's interface (`GitSide`, `AuthoritySide`) stays what the
//! crates program against. Over messages, a call becomes one of these
//! structs, candid-encoded as the one argument of an update method on the
//! other canister, whose reply is `Message::Reply`; the receiving canister's
//! endpoints take the same structs. A reply that will not decode counts as
//! lost (`Failure::Lost`): the call ran, and what it answered is gone.
//!
//! Three calls can carry more than the 2 MiB message limit: a job, with a
//! module and its proof; the release job `deploy_now` asks for; and a
//! record's artifact with its proof. Their bodies go in pieces of at most
//! `MAX_CHUNK` bytes: a job (a candid-encoded `Job`) is staged on the
//! authority, chunk by chunk, ahead of the `submit_job` that names the
//! chunks and carries the last; a reply (a candid-encoded `Release` or
//! `Attested`) comes back as a head with the first chunk and a handle the
//! rest are fetched by (`Staged`, `ReplyChunk`).

use crate::authority_side::{Event, Published};
use crate::git_side::{Cover, DeployConfigs, Deploys, DomainSeen, PushPolicy, RecordKind, Retry, Standing};
use crate::side::{Failure, Fut, Reply};
use candid::CandidType;
use serde::Deserialize;

/// The most bytes one piece of a staged body carries: half the message
/// limit, which leaves the rest of the message and candid's framing room
/// to spare.
pub const MAX_CHUNK: usize = 1 << 20;

/// The most bytes an encoded job may come to, which both sides hold to:
/// what the governor takes for a module, which is the most of a job. The
/// authority refuses a larger one for good, and the git side's outbox
/// drops it.
pub const MAX_JOB_BYTES: usize = 32 << 20;

/// The most bytes a staged reply's body may come to, which both sides
/// hold to: a job at its most and one piece to spare for the reply's own
/// framing. The git side stages nothing larger, and the authority asks
/// for no more pieces than it takes (`MAX_STAGED_PIECES`), whatever the
/// head says: what the head claims is the git side's word, and the
/// authority would otherwise call for, and hold, as many as it named.
pub const MAX_STAGED_BYTES: usize = MAX_JOB_BYTES + MAX_CHUNK;

/// The most pieces past the head a staged reply has (`Staged::more`).
pub const MAX_STAGED_PIECES: u32 = (MAX_STAGED_BYTES.div_ceil(MAX_CHUNK) - 1) as u32;

/// One call across the boundary: its argument, where it goes, what comes
/// back.
pub trait Message: CandidType {
    /// The update method on the other canister.
    const METHOD: &'static str;
    /// What the method answers.
    type Reply: CandidType + for<'de> Deserialize<'de>;
}

/// What carries an encoded message to a method on the other canister and
/// brings its encoded reply back, or says why there is none.
pub trait Transport {
    fn call<'a>(&'a self, method: &'static str, arg: Vec<u8>) -> Fut<'a, Reply<Vec<u8>>>;

    /// `call`, with `cycles` attached. A transport that carries none (a
    /// test's) makes the call alone.
    fn call_paid<'a>(&'a self, method: &'static str, arg: Vec<u8>, cycles: u64) -> Fut<'a, Reply<Vec<u8>>> {
        let _ = cycles;
        self.call(method, arg)
    }

    /// `call_paid`, and how many of the cycles the callee kept: what the
    /// system did not refund with the answer. A transport that cannot
    /// tell counts them all kept.
    fn call_paid_kept<'a>(&'a self, method: &'static str, arg: Vec<u8>, cycles: u64) -> Fut<'a, Reply<(Vec<u8>, u64)>> {
        Box::pin(async move { Ok((self.call_paid(method, arg, cycles).await?, cycles)) })
    }
}

/// Send `message` over `transport` and decode its reply.
pub async fn send<T: Transport + ?Sized, M: Message>(transport: &T, message: M) -> Reply<M::Reply> {
    let arg = candid::encode_one(&message)
        .map_err(|e| Failure::NotDelivered(format!("{} not encodable: {e}", M::METHOD)))?;
    let reply = transport.call(M::METHOD, arg).await?;
    candid::decode_one::<M::Reply>(&reply).map_err(|e| Failure::Lost(format!("{}'s reply undecodable: {e}", M::METHOD)))
}

/// `send`, with `cycles` attached.
pub async fn send_paid<T: Transport + ?Sized, M: Message>(transport: &T, message: M, cycles: u64) -> Reply<M::Reply> {
    let arg = candid::encode_one(&message)
        .map_err(|e| Failure::NotDelivered(format!("{} not encodable: {e}", M::METHOD)))?;
    let reply = transport.call_paid(M::METHOD, arg, cycles).await?;
    candid::decode_one::<M::Reply>(&reply).map_err(|e| Failure::Lost(format!("{}'s reply undecodable: {e}", M::METHOD)))
}

/// `send_paid`, with what the callee kept of the cycles.
pub async fn send_paid_kept<T: Transport + ?Sized, M: Message>(transport: &T, message: M, cycles: u64) -> Reply<crate::git_side::Paid<M::Reply>> {
    let arg = candid::encode_one(&message)
        .map_err(|e| Failure::NotDelivered(format!("{} not encodable: {e}", M::METHOD)))?;
    let (reply, kept) = transport.call_paid_kept(M::METHOD, arg, cycles).await?;
    let answer = candid::decode_one::<M::Reply>(&reply).map_err(|e| Failure::Lost(format!("{}'s reply undecodable: {e}", M::METHOD)))?;
    Ok(crate::git_side::Paid { answer, kept })
}

/// A body in pieces of at most `MAX_CHUNK` bytes: never none, so the last
/// piece is always there to send with the call that names the others.
pub fn pieces(body: &[u8]) -> Vec<&[u8]> {
    if body.is_empty() {
        return vec![&[]];
    }
    body.chunks(MAX_CHUNK).collect()
}

/// A reply too large for one message: the first chunk of its encoded
/// body, and how many more chunks `reply_chunk` serves under `handle`,
/// numbered 1 to `more`. `handle` is 0 when there are none.
#[derive(CandidType, Deserialize)]
pub struct Staged {
    pub handle: u64,
    pub more: u32,
    pub head: Vec<u8>,
}

macro_rules! messages {
    ($( $(#[$doc:meta])* $name:ident = $method:literal -> $reply:ty { $($field:ident : $ty:ty),* $(,)? } )*) => {$(
        $(#[$doc])*
        #[derive(CandidType, Deserialize)]
        pub struct $name {
            $(pub $field: $ty,)*
        }

        impl Message for $name {
            const METHOD: &'static str = $method;
            type Reply = $reply;
        }
    )*};
}

// What the authority sends the git canister (GitSide).
messages! {
    /// `GitSide::set_deploy_configs`.
    SetDeployConfigs = "set_deploy_configs" -> () { repo: String, seq: u64, configs: DeployConfigs }
    /// `GitSide::set_push_policy`.
    SetPushPolicy = "set_push_policy" -> () { repo: String, seq: u64, policy: PushPolicy }
    /// `GitSide::set_cover` (2026-11). A git side from before it has no
    /// such method, and the write is retried until it has.
    SetCover = "set_cover" -> () { payer: candid::Principal, seq: u64, cover: Cover }
    /// `GitSide::set_approved`. `deploys` came in 2026-12. A git side
    /// from before it ignores it and builds a job as before, which the
    /// authority charges or refuses as it arrives; one from after it
    /// reads an authority's message from before as no word on what is
    /// taken, and builds as before.
    SetApproved = "set_approved" -> () { repo: String, seq: u64, approved: Option<Vec<String>>, retry: Option<Retry>, deploys: Option<Deploys> }
    /// `GitSide::set_site`.
    SetSite = "set_site" -> Result<(), String> { repo: String, root: String }
    /// `GitSide::set_site_domains`. `proven` came in 2026-12. A git side
    /// from before it ignores it and refuses a domain another site holds,
    /// as before. One from after it reads an authority's message from
    /// before as no name proven, and refuses every name a list adds: the
    /// authority is upgraded first. `seen` came after it, with
    /// `get_domain_site`: a message without it (an operator's call, or an
    /// authority from before) is taken on its proofs alone.
    SetSiteDomains = "set_site_domains" -> Result<(), String> { repo: String, domains: Vec<String>, proven: Option<Vec<String>>, seen: Option<Vec<DomainSeen>> }
    /// `GitSide::check_new_repo`.
    CheckNewRepo = "check_new_repo" -> Result<String, String> { name: String }
    /// `GitSide::create_repo`.
    CreateRepo = "create_repo" -> Result<(), String> { name: String }
    /// `GitSide::has_commit`; `oid` is the 20 bytes. `repo` came with the
    /// rule that the commit is the repo's (2026-11): a git side from
    /// before it ignores the field and answers for the whole store, and
    /// one from after refuses a message without it.
    HasCommit = "has_commit" -> bool { oid: Vec<u8>, repo: String }
    /// `GitSide::reset_history` (2027-01); `commit` is the 20 bytes. A
    /// git side from before it has no such method, and the authority's
    /// ask goes unanswered.
    ResetHistory = "reset_history" -> Result<u64, String> { repo: String, commit: Vec<u8> }
    /// `GitSide::standings` (2026-11). A git side from before it has no
    /// such method, and the authority's ask goes unanswered.
    Standings = "standings" -> Vec<Standing> { repo: String, keys: Vec<String> }
    /// `GitSide::record_artifact`; the body is the encoded `Attested`.
    RecordArtifact = "record_artifact" -> Result<Staged, String> { repo: String, kind: RecordKind }
    /// `GitSide::release_job`; the body is the encoded `Release`.
    ReleaseJob = "release_job" -> Result<Staged, String> { repo: String }
    /// The rest of a staged reply: chunk `index` (1 to `more`) of the
    /// body under `handle`.
    ReplyChunk = "reply_chunk" -> Result<Vec<u8>, String> { handle: u64, index: u32 }
    /// `GitSide::set_site_host` (2026-12), with `cycles` attached when on.
    SetSiteHost = "set_site_host" -> Result<crate::git_side::SiteHostChange, String> { repo: String, on: bool, cycles: u64 }
    /// `GitSide::site_hosts` (2026-12).
    SiteHosts = "site_hosts" -> Vec<crate::git_side::SiteHostOf> {}
    /// `GitSide::site_host_cycles` (2026-12-22).
    SiteHostCycles = "site_host_cycles" -> Vec<crate::git_side::SiteHostOf> { repos: Vec<String> }
}

// What the git canister sends the authority (AuthoritySide).
messages! {
    /// `AuthoritySide::charge_push`. `read`, `payer` and `refused` came in
    /// 2026-11: a git side from before them sends none, and an authority
    /// from before them ignores all three. `job` (2026-12) likewise: the
    /// bytes of the deploy job the push hands over, charged with it.
    ChargePush = "charge_push" -> Result<(), String> { repo: String, bytes: u64, read: Option<u64>, payer: Option<candid::Principal>, refused: Option<bool>, job: Option<u64> }
    /// Chunk `index` (from 0) of the job outbox item `seq` submits for
    /// `commit` of `repo`, ahead of the `submit_job` that names it; `total`
    /// is the whole body's length. Staging the same chunk again is fine,
    /// as a retry does. The authority's `Err` is final: a job over
    /// `MAX_JOB_BYTES`, or one whose chunks outrun `total`, is recorded as
    /// the commit's failed deploy, and the git side drops the item.
    StageJob = "stage_job" -> Result<(), String> { seq: u64, repo: String, commit: String, total: u64, index: u32, bytes: Vec<u8> }
    /// `AuthoritySide::submit_job`: the job's body is the `staged` chunks
    /// staged before, in index order, then `tail`. The authority's `Err`
    /// says it does not hold the chunks (an upgrade dropped them) and took
    /// nothing: the git side stages them again, later.
    SubmitJob = "submit_job" -> Result<(), String> { seq: u64, repo: String, commit: String, staged: u32, tail: Vec<u8> }
    /// `AuthoritySide::notify`.
    Notify = "notify" -> () { seq: u64, event: Event }
    /// `AuthoritySide::publish_git_record`.
    PublishGitRecord = "publish_git_record" -> Result<Published, String> { commit: String, module_sha256: String }
    /// `AuthoritySide::publish_site_host_record` (2026-12).
    PublishSiteHostRecord = "publish_site_host_record" -> Result<Published, String> { commit: String, module_sha256: String }
    /// `AuthoritySide::site_host_returned` (2026-12-22), with the cycles
    /// attached: the authority counts what it takes of them.
    SiteHostReturned = "site_host_returned" -> u64 { repo: String }
    /// `AuthoritySide::charge_copy` (2026-12-22).
    ChargeCopy = "charge_copy" -> Result<(), String> { repo: String, seq: u64, bytes: u64 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::side::ready;
    use futures::executor::block_on;
    use std::cell::RefCell;

    #[test]
    fn a_body_goes_in_pieces_of_at_most_a_chunk() {
        assert_eq!(pieces(&[]).len(), 1, "an empty body is one empty piece");
        let one = vec![1u8; MAX_CHUNK];
        assert_eq!(pieces(&one).len(), 1);
        let over = vec![1u8; MAX_CHUNK + 1];
        let p = pieces(&over);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].len(), MAX_CHUNK);
        assert_eq!(p[1].len(), 1);
        assert_eq!(p.concat(), over);
    }

    /// A transport that answers every call with the bytes it was given,
    /// recording the method.
    struct Canned {
        reply: Vec<u8>,
        calls: RefCell<Vec<&'static str>>,
    }

    impl Transport for Canned {
        fn call<'a>(&'a self, method: &'static str, arg: Vec<u8>) -> Fut<'a, Reply<Vec<u8>>> {
            self.calls.borrow_mut().push(method);
            let m: CheckNewRepo = candid::decode_one(&arg).expect("the argument is the message");
            assert_eq!(m.name, "r");
            ready(Ok(self.reply.clone()))
        }
    }

    /// A message goes to its method as one candid argument; its reply
    /// decodes as the message says, and one that does not is lost.
    #[test]
    fn a_message_is_sent_to_its_method_and_its_reply_decoded() {
        let t = Canned {
            reply: candid::encode_one(Ok::<String, String>("label".into())).unwrap(),
            calls: RefCell::new(Vec::new()),
        };
        let reply = block_on(send(&t, CheckNewRepo { name: "r".into() }));
        assert_eq!(reply, Ok(Ok("label".into())));
        assert_eq!(*t.calls.borrow(), vec![CheckNewRepo::METHOD]);

        let t = Canned {
            reply: candid::encode_one(42u64).unwrap(),
            calls: RefCell::new(Vec::new()),
        };
        match block_on(send(&t, CheckNewRepo { name: "r".into() })) {
            Err(Failure::Lost(e)) => assert!(e.contains("undecodable"), "{e}"),
            other => panic!("{other:?}"),
        }
    }

    /// `SetSiteDomains` before `proven` (2026-12): what an authority from
    /// before it sends reads as no name proven, and what one from after
    /// sends reads, at a git side from before, as the list alone.
    #[test]
    fn set_site_domains_reads_across_proven() {
        #[derive(CandidType, Deserialize)]
        struct Before {
            repo: String,
            domains: Vec<String>,
        }
        let old = candid::encode_one(Before { repo: "r".into(), domains: vec!["a.example".into()] }).unwrap();
        let m: SetSiteDomains = candid::decode_one(&old).unwrap();
        assert_eq!((m.repo.as_str(), m.domains.as_slice(), m.proven, m.seen), ("r", &["a.example".to_string()][..], None, None));
        let new = candid::encode_one(SetSiteDomains { repo: "r".into(), domains: vec!["a.example".into()], proven: Some(vec!["a.example".into()]), seen: Some(vec![]) }).unwrap();
        let m: Before = candid::decode_one(&new).unwrap();
        assert_eq!((m.repo.as_str(), m.domains.as_slice()), ("r", &["a.example".to_string()][..]));
    }

    /// `SetApproved` before `deploys` (2026-12): what an authority from
    /// before it sends reads as no word on what it takes, and what one
    /// from after sends reads, at a git side from before, as the set and
    /// the retry alone.
    #[test]
    fn set_approved_reads_across_deploys() {
        #[derive(CandidType, Deserialize)]
        struct Before {
            repo: String,
            seq: u64,
            approved: Option<Vec<String>>,
            retry: Option<Retry>,
        }
        let retry = || Some(Retry { running: Some("c".into()) });
        let old = candid::encode_one(Before { repo: "r".into(), seq: 7, approved: Some(vec!["k".into()]), retry: retry() }).unwrap();
        let m: SetApproved = candid::decode_one(&old).unwrap();
        assert_eq!((m.repo.as_str(), m.seq, m.approved, m.retry, m.deploys), ("r", 7, Some(vec!["k".to_string()]), retry(), None));
        let deploys = Deploys { carries: 9, moot: vec!["c".into()] };
        let new = candid::encode_one(SetApproved { repo: "r".into(), seq: 8, approved: None, retry: retry(), deploys: Some(deploys) }).unwrap();
        let m: Before = candid::decode_one(&new).unwrap();
        assert_eq!((m.repo.as_str(), m.seq, m.approved, m.retry), ("r", 8, None, retry()));
    }
}
