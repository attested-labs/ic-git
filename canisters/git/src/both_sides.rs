//! Tests that run both sides of the cut together: an authority decision
//! and its effect on the git side, and a push through this canister's own
//! endpoint, charged by the authority. The authority is its crate itself,
//! installed in place of the canister this one calls (`fixtures::sides`),
//! so every answer is ready at once. Each side's own behavior is tested
//! in its crate. Until 2026-12 these ran in a third canister that linked
//! both sides, which no deployment used.

use crate::clock::set_test_now;
use crate::fixtures::{body_json, get, run, seed, sides};
use crate::{mirror, store, tokens};
use ic_git_authority::deploy;
use candid::Principal;
use tenancy::Role;

/// The authority's flows that await the git side, driven to completion
/// (`fixtures::run`); the rest of the module as it is.
mod tenancy {
    pub use ic_git_authority::tenancy::*;
    use crate::fixtures::run;
    use candid::Principal;

    pub fn create_repo(name: &str, who: &Principal, operator: bool) -> Result<(), String> {
        run(ic_git_authority::tenancy::create_repo(name, who, operator))
    }

    pub fn add_member(repo: &str, who: &Principal, operator: bool, target: Principal, role: Role) -> Result<Vec<Member>, String> {
        run(ic_git_authority::tenancy::add_member(repo, who, operator, target, role))
    }

    pub fn remove_member(repo: &str, who: &Principal, operator: bool, target: Principal) -> Result<Vec<Member>, String> {
        run(ic_git_authority::tenancy::remove_member(repo, who, operator, target))
    }

    pub fn transfer_repo(repo: &str, who: &Principal, operator: bool, new_owner: Principal) -> Result<(), String> {
        run(ic_git_authority::tenancy::transfer_repo(repo, who, operator, new_owner))?;
        run(ic_git_authority::tenancy::accept_transfer(repo, &new_owner))
    }

    pub fn set_required_votes(repo: &str, who: &Principal, operator: bool, k: u32) -> Result<(), String> {
        run(ic_git_authority::tenancy::set_required_votes(repo, who, operator, k))
    }

    pub fn cast_ballot(repo: &str, who: &Principal, commit_hex: &str, decision: Vote, reason: Option<String>) -> Result<Tally, String> {
        run(ic_git_authority::tenancy::cast_ballot(repo, who, commit_hex, decision, reason)).map(|c| c.tally)
    }

    pub fn propose_policy_change(repo: &str, who: &Principal, change: PolicyChange, decision: Vote, reason: Option<String>) -> Result<(Tally, Option<PolicyChange>), String> {
        run(ic_git_authority::tenancy::propose_policy_change(repo, who, change, decision, reason))
    }
}

/// Likewise the config setters.
mod configs {
    pub use ic_git_authority::configs::*;
    use crate::fixtures::run;

    pub fn set_wasm(repo: &str, target: String, source_path: String) -> Result<(), String> {
        run(ic_git_authority::configs::set_wasm(repo, target, source_path))
    }
}

const T0: u64 = 1_000 * 86_400 * 1_000_000_000;

/// Against the real write rule: removing a writer, demoting one to
/// voter, and transferring the repo each revoke the tokens of whoever
/// lost write access, and only theirs -- as the change is saved, through
/// the push-policy mirror (mirror::set_push_policy), with no sweep.
#[test]
fn losing_write_access_revokes_your_tokens() {
    sides();
    set_test_now(T0);
    let (owner, w1, w2, next) = (Principal::from_slice(&[9; 8]), Principal::from_slice(&[10; 8]), Principal::from_slice(&[11; 8]), Principal::from_slice(&[12; 8]));
    tenancy::credit(&owner, 10_000_000_000);
    tenancy::create_repo("acl", &owner, false).unwrap();
    tenancy::add_member("acl", &owner, false, w1, Role::Writer).unwrap();
    tenancy::add_member("acl", &owner, false, w2, Role::Writer).unwrap();
    tokens::mint("acl", "tok-owner", owner, None, None).unwrap();
    tokens::mint("acl", "tok-w1", w1, None, None).unwrap();
    tokens::mint("acl", "tok-w2", w2, None, None).unwrap();
    let sweep = || tokens::revoke_unless("acl", |p| mirror::may_write("acl", p, false).is_ok());

    tenancy::remove_member("acl", &owner, false, w1).unwrap();
    assert_eq!(tokens::authorize("tok-w1"), None);
    assert_eq!(tokens::authorize("tok-w2").as_deref(), Some("acl"));

    tenancy::add_member("acl", &owner, false, w2, Role::Voter).unwrap();
    assert_eq!(tokens::authorize("tok-w2"), None);

    assert_eq!(tokens::authorize("tok-owner").as_deref(), Some("acl"));
    tenancy::transfer_repo("acl", &owner, false, next).unwrap();
    assert_eq!(tokens::authorize("tok-owner"), None);
    assert_eq!(sweep(), 0, "nothing was left for a sweep");
}

// The authority's /api views (api_authority.rs), over repos seeded through
// the git side and asked through the canister's /api dispatcher.

#[test]
fn tenancy_views() {
    let (_, c2) = seed("api-ten");
    let owner = Principal::from_slice(&[7; 8]);
    let voter = Principal::from_slice(&[8; 8]);
    tenancy::credit(&owner, 10_000_000_000);
    tenancy::create_repo("api-ten-owned", &owner, false).unwrap();
    tenancy::add_member("api-ten-owned", &owner, false, voter, tenancy::Role::Voter).unwrap();

    let legacy = body_json(&get("/api/api-ten/info"));
    assert_eq!(legacy["exempt"], true);
    assert!(legacy["owner"].is_null());
    let owned = body_json(&get("/api/api-ten-owned/info"));
    assert_eq!(owned["owner"], owner.to_text());
    assert_eq!(owned["members"][0]["role"], "voter");
    assert_eq!(owned["exempt"], false);
    assert_eq!(owned["governed"], false);
    assert_eq!(body_json(&get("/api/api-ten-owned/proposals")).as_array().unwrap().len(), 0);

    let acct = body_json(&get(&format!("/api/account/{}", owner.to_text())));
    assert_eq!(acct["balance"], 10_000_000_000u64 - tenancy::pricing().create_repo);
    assert_eq!(acct["repos"][0], "api-ten-owned");
    assert_eq!(get("/api/account/not-a-principal").status_code, 400);

    assert_eq!(body_json(&get("/api/pricing"))["push_base"], tenancy::pricing().push_base);
    // Votes on the seeded repo's tip (an object that exists): none yet,
    // and the legacy repo requires none.
    let v = body_json(&get(&format!("/api/api-ten/votes/{}", store::oid_hex(&c2))));
    assert_eq!(v["ballots"].as_array().unwrap().len(), 0);
    assert_eq!((v["required"].as_u64(), v["reached"].as_bool()), (Some(0), Some(true)));
    assert_eq!(get("/api/api-ten-owned/votes/not-an-oid").status_code, 400);

    // On the owned repo: an approval and an objection with its reason,
    // and the count they leave: 1 - 1 against a threshold of 1, on a
    // commit of the repo's own: the seeded repo's, though the store holds
    // it, is not one a ballot here is taken on.
    let hex = store::oid_hex(&store::commit_file_for_tests("api-ten-owned", "f", b"owned", None));
    let other = tenancy::cast_ballot("api-ten-owned", &owner, &store::oid_hex(&c2), tenancy::Vote::Approve, None);
    assert!(other.unwrap_err().contains("no such commit in api-ten-owned"));
    tenancy::set_required_votes("api-ten-owned", &owner, false, 1).unwrap();
    tenancy::cast_ballot("api-ten-owned", &owner, &hex, tenancy::Vote::Approve, None).unwrap();
    tenancy::cast_ballot("api-ten-owned", &voter, &hex, tenancy::Vote::Object, Some("needs a test".into())).unwrap();
    let v = body_json(&get(&format!("/api/api-ten-owned/votes/{hex}")));
    assert_eq!(
        (v["approvals"].as_u64(), v["objections"].as_u64(), v["required"].as_u64(), v["reached"].as_bool()),
        (Some(1), Some(1), Some(1), Some(false))
    );
    let ballots = v["ballots"].as_array().unwrap();
    let obj = ballots.iter().find(|b| b["principal"] == voter.to_text()).unwrap();
    assert_eq!((obj["decision"].as_str(), obj["approve"].as_bool()), (Some("object"), Some(false)));
    assert_eq!(obj["reason"], "needs a test");
    let yes = ballots.iter().find(|b| b["principal"] == owner.to_text()).unwrap();
    assert_eq!((yes["decision"].as_str(), yes["approve"].as_bool()), (Some("approve"), Some(true)));
    assert!(yes["reason"].is_null());

    assert_eq!((obj["counts"].as_bool(), yes["counts"].as_bool()), (Some(true), Some(true)));

    // The objector leaves the policy: the ballot stays on record, marked
    // as no longer counting, and the count goes on without it.
    tenancy::remove_member("api-ten-owned", &owner, false, voter).unwrap();
    let v = body_json(&get(&format!("/api/api-ten-owned/votes/{hex}")));
    assert_eq!(
        (v["approvals"].as_u64(), v["objections"].as_u64(), v["reached"].as_bool()),
        (Some(1), Some(0), Some(true))
    );
    let ballots = v["ballots"].as_array().unwrap();
    let obj = ballots.iter().find(|b| b["principal"] == voter.to_text()).unwrap();
    assert_eq!((obj["decision"].as_str(), obj["counts"].as_bool()), (Some("object"), Some(false)));
    let yes = ballots.iter().find(|b| b["principal"] == owner.to_text()).unwrap();
    assert_eq!(yes["counts"], true);

    // Governed: info says so, and a pending policy change is listed with
    // its ballots and the candid variant as JSON.
    tenancy::set_app_canister("api-ten-owned", Principal::from_slice(&[6; 8])).unwrap();
    tenancy::mark_governed("api-ten-owned", &owner).unwrap();
    assert_eq!(body_json(&get("/api/api-ten-owned/info"))["governed"], true);
    // The owner is the one approver and K = 1: each approval applies at
    // once, nothing pending.
    tenancy::propose_policy_change("api-ten-owned", &owner, tenancy::PolicyChange::AddVoter { principal: voter }, tenancy::Vote::Approve, None).unwrap();
    tenancy::propose_policy_change("api-ten-owned", &owner, tenancy::PolicyChange::RequiredVotes { k: 2 }, tenancy::Vote::Approve, None).unwrap();
    assert_eq!(body_json(&get("/api/api-ten-owned/proposals")).as_array().unwrap().len(), 0);
    // With K = 2 a proposal waits, and is listed.
    let third = Principal::from_slice(&[5; 8]);
    tenancy::propose_policy_change("api-ten-owned", &voter, tenancy::PolicyChange::AddVoter { principal: third }, tenancy::Vote::Approve, Some("two eyes".into())).unwrap();
    let props = body_json(&get("/api/api-ten-owned/proposals"));
    let props = props.as_array().unwrap();
    assert_eq!(props.len(), 1);
    assert_eq!(props[0]["change"]["AddVoter"]["principal"], third.to_text());
    assert_eq!((props[0]["approvals"].as_u64(), props[0]["required"].as_u64(), props[0]["reached"].as_bool()), (Some(1), Some(2), Some(false)));
    assert_eq!(props[0]["ballots"][0]["reason"], "two eyes");
}

#[test]
fn deploys_report_what_was_installed_not_the_tip() {
    let (c1, c2) = seed("api-dep");
    let empty = body_json(&get("/api/api-dep/deploys"));
    assert!(empty["config"].is_null());
    assert!(empty["status"].is_null());
    assert_eq!(empty["history"].as_array().unwrap().len(), 0);

    let target = Principal::from_slice(&[9; 8]).to_text();
    configs::set_wasm("api-dep", target.clone(), "app.wasm".into()).unwrap();
    let cfg = configs::get_wasm("api-dep").unwrap();
    // c1 was installed; c2 (the tip) was pushed later and failed.
    deploy::record_for_tests("api-dep", &cfg, &deploy::DeployStatus {
        commit: store::oid_hex(&c1),
        ok: true,
        message: format!("install to {target}"),
        wasm_len: 7,
        wasm_sha256: "ab".repeat(32),
    });
    deploy::record_for_tests("api-dep", &cfg, &deploy::DeployStatus {
        commit: store::oid_hex(&c2),
        ok: false,
        message: "install_code: rejected".into(),
        wasm_len: 0,
        wasm_sha256: String::new(),
    });

    let v = body_json(&get("/api/api-dep/deploys"));
    assert_eq!(v["config"]["target"], target);
    assert_eq!(v["config"]["source_path"], "app.wasm");
    assert_eq!(v["config"]["mode"], "upgrade");
    let h = v["history"].as_array().unwrap();
    assert_eq!(h.len(), 2);
    assert_eq!(h[0]["commit"], store::oid_hex(&c1));
    assert_eq!(h[0]["target"], target);
    assert_eq!(h[0]["ok"], true);
    assert_eq!(h[0]["wasm_sha256"], "ab".repeat(32));
    assert_eq!(h[1]["commit"], store::oid_hex(&c2));
    assert_eq!(h[1]["ok"], false);
    assert_eq!(get("/api/nope/deploys").status_code, 404);
}

// The push path's failure rule (phase 3, step 8), against an authority
// that does not answer the charge, or whose answer arrives after the
// writers changed.

mod push {
    use super::*;
    use crate::{smart_http, to_authority};
    use ic_git_authority::for_git;
    use base64::Engine;
    use ic_dev_kit_rs::http::{HttpRequest, HttpResponse};
    use ic_git_types::authority_side::{AuthoritySide, Event, Published, PushCharge};
    use ic_git_types::deploy::Job;
    use ic_git_types::side::{ready, Failure, Fut, Reply};
    use std::cell::Cell;
    use std::rc::Rc;

    /// The real authority, with the next charge failing as told, or landing
    /// after the repo's writers changed.
    #[derive(Default)]
    pub struct Flaky {
        pub fail: Cell<Option<Failure>>,
        pub drop_writers: Cell<bool>,
    }

    impl AuthoritySide for Flaky {
        fn charge_push<'a>(&'a self, repo: &'a str, charge: PushCharge) -> Fut<'a, Reply<Result<(), String>>> {
            if let Some(f) = self.fail.take() {
                return ready(Err(f));
            }
            let reply = for_git::Authority.charge_push(repo, charge);
            if self.drop_writers.take() {
                // While the charge was in flight the writers changed, and
                // the authority's mirror write landed before the answer.
                mirror::set_push_policy(repo, u64::MAX, mirror::PushPolicy::default(), |_| false);
            }
            reply
        }

        fn submit_job<'a>(&'a self, seq: u64, repo: &'a str, commit_hex: &'a str, job: Job) -> Fut<'a, Reply<Result<(), String>>> {
            for_git::Authority.submit_job(seq, repo, commit_hex, job)
        }

        fn notify<'a>(&'a self, seq: u64, event: Event) -> Fut<'a, Reply<()>> {
            for_git::Authority.notify(seq, event)
        }

        fn publish_git_record<'a>(&'a self, commit_hex: &'a str, module_sha256_hex: &'a str) -> Fut<'a, Reply<Result<Published, String>>> {
            for_git::Authority.publish_git_record(commit_hex, module_sha256_hex)
        }
    }

    /// A push creating `refname` at `oid`, with no pack (the object is
    /// there already), through the canister's receive-pack endpoint.
    fn push(repo: &str, token: &str, refname: &str, oid: &store::Oid) -> HttpResponse {
        run(crate::http_request_update(request(repo, token, refname, oid, &[])))
    }

    /// The request of such a push, `pack` after its commands.
    fn request(repo: &str, token: &str, refname: &str, oid: &store::Oid, pack: &[u8]) -> HttpRequest {
        let mut body = smart_http::pkt_line(
            format!("{} {} {refname}\0 report-status\n", smart_http::ZERO_OID, store::oid_hex(oid)).as_bytes(),
        );
        body.extend_from_slice(smart_http::FLUSH_PKT);
        body.extend_from_slice(pack);
        HttpRequest {
            method: "POST".into(),
            url: format!("/{repo}.git/git-receive-pack"),
            headers: vec![("authorization".into(), basic(token))],
            body,
        }
    }

    fn basic(token: &str) -> String {
        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("ic:{token}")))
    }

    /// A push its payer's balance does not cover is refused at ingress, and
    /// by the canister before its pack is read: uncharged, when it reached
    /// the canister without the filter (a canister's call; one the filter
    /// took in is charged as refused, a_push_refused_at_its_hold_...). The
    /// advertisement says why, where git shows it. A deposit lifts it once
    /// the git side has heard of it.
    #[test]
    fn a_push_nobody_will_pay_for_is_not_taken_in() {
        sides();
        set_test_now(T0);
        let owner = Principal::from_slice(&[22; 8]);
        let pr = tenancy::pricing();
        // Left with a push's base fee, which pays for no byte of it.
        tenancy::credit(&owner, pr.create_repo + pr.push_base);
        tenancy::create_repo("push-short", &owner, false).unwrap();
        tokens::mint("push-short", "tok-short", owner, None, None).unwrap();
        let blob = store::put_object(store::ObjectType::Blob, b"short");
        let before = tenancy::balance(&owner);
        assert_eq!(before, pr.push_base);

        let req = request("push-short", "tok-short", "refs/tags/one", &blob, &[]);
        let e = crate::push_at_ingress(&candid::encode_one(&req).unwrap()).unwrap_err();
        assert!(e.contains("insufficient balance for push") && e.contains(&owner.to_text()), "{e}");
        crate::FROM_CANISTER.with(|c| c.set(true));
        let report = String::from_utf8(push("push-short", "tok-short", "refs/tags/one", &blob).body).unwrap();
        crate::FROM_CANISTER.with(|c| c.set(false));
        assert!(report.contains("insufficient balance for push"), "{report}");
        assert!(store::get_ref("push-short", "refs/tags/one").is_none());
        assert_eq!(tenancy::balance(&owner), before, "nothing charged");
        let ad = crate::routed(&HttpRequest {
            method: "GET".into(),
            url: "/push-short.git/info/refs?service=git-receive-pack".into(),
            headers: vec![("authorization".into(), basic("tok-short"))],
            body: Vec::new(),
        });
        assert_eq!(ad.status_code, 403);
        assert!(String::from_utf8_lossy(&ad.body).contains("insufficient balance for push"));

        // A deposit: the git side takes the push once the cover is written.
        tenancy::credit(&owner, 1_000_000_000);
        assert!(ic_git_authority::mirrors::covers_pending().contains(&owner));
        assert!(crate::push_at_ingress(&candid::encode_one(&req).unwrap()).is_err(), "not yet heard");
        run(ic_git_authority::mirrors::flush_all());
        assert_eq!(crate::push_at_ingress(&candid::encode_one(&req).unwrap()), Ok(()));
        let report = String::from_utf8(push("push-short", "tok-short", "refs/tags/one", &blob).body).unwrap();
        assert!(report.contains("ok refs/tags/one"), "{report}");
        assert_eq!(tenancy::balance(&owner), before + 1_000_000_000 - pr.push_base - pr.push_per_byte * req.body.len() as u64);
        // The charge marked the cover, and the git side counted it spent
        // meanwhile: what it holds is never more than the balance.
        assert!(ic_git_authority::mirrors::covers_pending().contains(&owner));
        run(ic_git_authority::mirrors::flush_all());
        assert!(ic_git_authority::mirrors::covers_pending().is_empty());
    }

    /// A push refused once it is taken in is charged for its request's
    /// bytes, which the cover paid for: one that is no request, one
    /// refused for its signature, one whose pack cannot be read. Until
    /// 2026-11 the first two cost nothing, and a writer could send 2 MiB
    /// of them as often as they liked.
    #[test]
    fn a_push_refused_once_taken_in_is_charged_for_its_bytes() {
        sides();
        set_test_now(T0);
        let owner = Principal::from_slice(&[24; 8]);
        let pr = tenancy::pricing();
        tenancy::credit(&owner, 10_000_000_000);
        tenancy::create_repo("push-refused", &owner, false).unwrap();
        tokens::mint("push-refused", "tok-refused", owner, None, None).unwrap();
        let blob = store::put_object(store::ObjectType::Blob, b"refused");
        let fee = |len: usize| pr.push_base + pr.push_per_byte * len as u64;
        let sent = |body: Vec<u8>| {
            let len = body.len();
            let before = tenancy::balance(&owner);
            let report = String::from_utf8(run(crate::http_request_update(HttpRequest { body, ..request("push-refused", "tok-refused", "refs/tags/x", &blob, &[]) })).body).unwrap();
            (report, before - tenancy::balance(&owner), len)
        };
        let (report, paid, len) = sent(b"xxxx not a request".to_vec());
        assert!(report.contains("unpack"), "{report}");
        assert_eq!(paid, fee(len));
        let (report, paid, len) = sent(request("push-refused", "tok-refused", "refs/tags/x", &blob, b"PACK junk").body);
        assert!(report.contains("unpack"), "{report}");
        assert_eq!(paid, fee(len));
        run(ic_git_authority::tenancy::set_require_signed_push("push-refused", &owner, false, true)).unwrap();
        let (report, paid, len) = sent(request("push-refused", "tok-refused", "refs/tags/x", &blob, &[]).body);
        assert!(report.contains("requires signed pushes"), "{report}");
        assert_eq!(paid, fee(len));
        assert!(store::get_ref("push-refused", "refs/tags/x").is_none());
    }

    /// A push taken in on a token that has since stopped authorizing
    /// (revoked, here) is refused and charged for its bytes: its holder
    /// could otherwise send a burst of pushes, revoke the token, and
    /// repeat with another. One on a token never the repo's, or long gone,
    /// is refused for nothing: the filter took none in. While frozen, the
    /// filter takes no push in.
    #[test]
    fn a_push_on_a_token_revoked_since_it_was_taken_in_is_charged() {
        sides();
        set_test_now(T0);
        let owner = Principal::from_slice(&[25; 8]);
        let pr = tenancy::pricing();
        tenancy::credit(&owner, 10_000_000_000);
        tenancy::create_repo("push-revoked", &owner, false).unwrap();
        tokens::mint("push-revoked", "tok-gone", owner, None, None).unwrap();
        let blob = store::put_object(store::ObjectType::Blob, b"revoked");
        let req = |token: &str| request("push-revoked", token, "refs/tags/x", &blob, &[]);
        assert_eq!(crate::push_at_ingress(&candid::encode_one(&req("tok-gone")).unwrap()), Ok(()));
        assert!(tokens::revoke("tok-gone"));
        let sent = |token: &str| {
            let r = req(token);
            let len = r.body.len() as u64;
            let before = tenancy::balance(&owner);
            let status = run(crate::http_request_update(r)).status_code;
            (status, before - tenancy::balance(&owner), len)
        };
        // A canister's call came through no filter: refused for nothing.
        crate::FROM_CANISTER.with(|c| c.set(true));
        let from_canister = sent("tok-gone");
        crate::FROM_CANISTER.with(|c| c.set(false));
        assert_eq!((from_canister.0, from_canister.1), (401, 0));
        assert_eq!(mirror::payable("push-revoked", 0), Ok(()), "and holds nothing");
        let (status, paid, len) = sent("tok-gone");
        assert_eq!((status, paid), (401, pr.push_base + pr.push_per_byte * len));
        assert_eq!(sent("tok-never").1, 0, "never the repo's token");
        set_test_now(T0 + tokens::LATELY_NS);
        assert_eq!(sent("tok-gone").1, 0, "long gone");
        tokens::mint("push-revoked", "tok-live", owner, None, None).unwrap();
        crate::transfer::freeze().unwrap();
        let refused = crate::push_at_ingress(&candid::encode_one(&req("tok-live")).unwrap());
        crate::transfer::unfreeze().unwrap();
        assert!(refused.as_ref().is_err_and(|e| e.contains("frozen")), "{refused:?}");
        assert_eq!(crate::push_at_ingress(&candid::encode_one(&req("tok-live")).unwrap()), Ok(()));
    }

    /// Pushes sent together all pass the filter on the cover as it was; one
    /// refused at the hold, the cover being spent by another meanwhile, is
    /// charged as refused, what the balance holds up to its fee. A
    /// canister's call, which came through no filter, is not.
    #[test]
    fn a_push_refused_at_its_hold_once_taken_in_is_charged() {
        sides();
        set_test_now(T0);
        let owner = Principal::from_slice(&[27; 8]);
        let pr = tenancy::pricing();
        tenancy::credit(&owner, 10_000_000_000);
        tenancy::create_repo("push-burst", &owner, false).unwrap();
        tokens::mint("push-burst", "tok-burst", owner, None, None).unwrap();
        let blob = store::put_object(store::ObjectType::Blob, b"burst");
        let req = || request("push-burst", "tok-burst", "refs/tags/x", &blob, &[]);
        assert_eq!(crate::push_at_ingress(&candid::encode_one(&req()).unwrap()), Ok(()));
        // Another push holds all but a little of the cover meanwhile.
        let left = tenancy::cover_of(&owner).cycles;
        std::mem::forget(mirror::hold("push-burst", (left - pr.push_base) / pr.push_per_byte - 10).unwrap());
        let sent = |from_canister: bool| {
            crate::FROM_CANISTER.with(|c| c.set(from_canister));
            let before = tenancy::balance(&owner);
            let report = String::from_utf8(run(crate::http_request_update(req())).body).unwrap();
            crate::FROM_CANISTER.with(|c| c.set(false));
            (report, before - tenancy::balance(&owner))
        };
        let (report, paid) = sent(true);
        assert!(report.contains("insufficient balance for push"), "{report}");
        assert_eq!(paid, 0, "a canister's call");
        let len = req().body.len() as u64;
        let (report, paid) = sent(false);
        assert!(report.contains("insufficient balance for push"), "{report}");
        assert_eq!(paid, pr.push_base + pr.push_per_byte * len);
        assert!(store::get_ref("push-burst", "refs/tags/x").is_none());
    }

    /// A push the authority refuses for want of its fee, the git side
    /// having heard of more than the balance holds (a debit its cover has
    /// not caught up with), is refused and charged what the balance holds,
    /// up to its request's fee: it was taken in and read.
    #[test]
    fn a_push_its_payer_cannot_pay_after_all_pays_what_is_left() {
        sides();
        set_test_now(T0);
        let owner = Principal::from_slice(&[26; 8]);
        let pr = tenancy::pricing();
        tenancy::credit(&owner, pr.create_repo + 10_000_000_000);
        tenancy::create_repo("push-short", &owner, false).unwrap();
        tokens::mint("push-short", "tok-short", owner, None, None).unwrap();
        let heard = tenancy::cover_of(&owner);
        tenancy::debit(&owner, tenancy::balance(&owner) - 1_000, "spent elsewhere").unwrap();
        assert!(mirror::set_cover(&owner, u64::MAX, heard), "the git side still holds what it heard");
        let blob = store::put_object(store::ObjectType::Blob, b"short");
        let req = request("push-short", "tok-short", "refs/tags/x", &blob, &[]);
        let report = String::from_utf8(run(crate::http_request_update(req)).body).unwrap();
        assert!(report.contains("insufficient balance for push"), "{report}");
        assert_eq!(tenancy::balance(&owner), 0, "what was left, the fee being more");
        assert!(store::get_ref("push-short", "refs/tags/x").is_none());
    }

    /// A pack its payer covers on the wire but not in what it stores is
    /// stopped as its object is deflated, once what it would store passes
    /// what its payer covers, and charged for the request's bytes or its
    /// read so far, whichever is more: it was read that far.
    #[test]
    fn a_pack_that_stores_more_than_its_payer_covers_is_charged_for_its_bytes() {
        sides();
        set_test_now(T0);
        let owner = Principal::from_slice(&[23; 8]);
        let pr = tenancy::pricing();
        tenancy::credit(&owner, pr.create_repo + 1_000_000_000);
        tenancy::create_repo("push-large", &owner, false).unwrap();
        tokens::mint("push-large", "tok-large", owner, None, None).unwrap();
        let (base, pack) = crate::pack::small_pack_large_store_for_tests();
        let req = request("push-large", "tok-large", "refs/tags/big", &base, &pack);
        assert_eq!(crate::push_at_ingress(&candid::encode_one(&req).unwrap()), Ok(()));
        let before = tenancy::balance(&owner);
        let len = req.body.len() as u64;
        let report = String::from_utf8(run(crate::http_request_update(req)).body).unwrap();
        assert!(report.contains("insufficient balance for push") && report.contains("would store"), "{report}");
        let would: u64 = report.split("would store ").nth(1).and_then(|r| r.split(' ').next()).and_then(|n| n.parse().ok()).unwrap();
        assert!(would > 100_000 && would < 480_544, "{would}");
        assert!(store::get_ref("push-large", "refs/tags/big").is_none());
        // Natively a byte of work is an instruction: the base read again,
        // the object built and hashed, and part of it deflated.
        let read = (before - tenancy::balance(&owner)) - pr.push_base;
        assert!(read > pr.push_per_byte * len && read > 1_000_000 && read < 1_500_000, "{read}");
    }

    /// A pack whose read costs more than its bytes (a delta building a
    /// large object out of a few bytes, here at a byte's price of one
    /// cycle) pays for the read; one whose read would cost more than its
    /// payer's cover is stopped part way, stores nothing, and pays for the
    /// read as far as it went, which the cover pays for. Natively a byte
    /// of the read's work counts as an instruction (pack::Meter).
    #[test]
    fn a_pack_pays_for_its_read_and_is_read_only_as_far_as_its_payer_covers() {
        sides();
        set_test_now(T0);
        let pr = tenancy::pricing();
        tenancy::set_pricing(tenancy::Pricing { push_base: 1_000, push_per_byte: 1, ..pr.clone() });
        let owner = Principal::from_slice(&[25; 8]);
        tenancy::credit(&owner, pr.create_repo + 10_000_000);
        tenancy::create_repo("push-read", &owner, false).unwrap();
        tokens::mint("push-read", "tok-read", owner, None, None).unwrap();
        run(ic_git_authority::mirrors::flush_all());
        let (base, pack) = crate::pack::small_pack_large_store_for_tests();
        let send = |refname: &str| {
            let before = tenancy::balance(&owner);
            let req = request("push-read", "tok-read", refname, &base, &pack);
            let report = String::from_utf8(run(crate::http_request_update(req)).body).unwrap();
            (report, before - tenancy::balance(&owner))
        };
        // Read in full: some 1.5 million of work for 480 thousand bytes.
        let (report, paid) = send("refs/tags/read");
        assert!(report.contains("ok refs/tags/read"), "{report}");
        assert!(paid > 1_000 + 3 * 480_000 && paid < 1_000 + 4 * 480_000, "{paid}");
        // With less left than that, stopped part way and charged for it.
        tenancy::debit(&owner, tenancy::balance(&owner) - 1_000_000, "test").unwrap();
        run(ic_git_authority::mirrors::flush_all());
        let (report, paid) = send("refs/tags/stopped");
        assert!(report.contains("insufficient balance for push") && report.contains("its read has cost"), "{report}");
        assert!(store::get_ref("push-read", "refs/tags/stopped").is_none());
        assert!(paid > 500_000 && paid <= 1_000_000, "{paid}");
        tenancy::set_pricing(pr);
    }

    /// A push stopped while its pack is read holds its read's charge while
    /// that charge is asked for, not its request's fee: other pushes run
    /// meanwhile, and would read again on the cover it spent. With no
    /// answer, the hold is kept until it lapses.
    #[test]
    fn a_push_stopped_while_read_holds_its_read_s_charge() {
        sides();
        set_test_now(T0);
        let pr = tenancy::pricing();
        tenancy::set_pricing(tenancy::Pricing { push_base: 1_000, push_per_byte: 1, ..pr.clone() });
        let owner = Principal::from_slice(&[28; 8]);
        tenancy::credit(&owner, pr.create_repo + 10_000_000);
        tenancy::create_repo("push-held", &owner, false).unwrap();
        tokens::mint("push-held", "tok-held", owner, None, None).unwrap();
        tenancy::debit(&owner, tenancy::balance(&owner) - 1_000_000, "test").unwrap();
        run(ic_git_authority::mirrors::flush_all());
        let (base, pack) = crate::pack::small_pack_large_store_for_tests();
        let req = request("push-held", "tok-held", "refs/tags/held", &base, &pack);
        assert!(req.body.len() < 100_000, "the request's own fee is a tenth of the cover at most");
        let authority = Rc::new(Flaky::default());
        to_authority::set_test_side(Some(authority.clone()));
        authority.fail.set(Some(Failure::Lost("gone".into())));
        let report = String::from_utf8(run(crate::http_request_update(req)).body).unwrap();
        assert!(report.contains("insufficient balance for push") && report.contains("its read has cost"), "{report}");
        let e = mirror::payable("push-held", 0).unwrap_err();
        assert!(e.contains("insufficient balance for push"), "the read's charge is held: {e}");
        set_test_now(T0 + mirror::HOLD_NS);
        assert_eq!(mirror::payable("push-held", 0), Ok(()), "until the hold lapses");
        to_authority::set_test_side(None);
        tenancy::set_pricing(pr);
    }

    #[test]
    fn a_push_waits_for_the_charge_and_checks_its_writer_again() {
        sides();
        set_test_now(T0);
        let owner = Principal::from_slice(&[21; 8]);
        tenancy::credit(&owner, 10_000_000_000);
        tenancy::create_repo("push-ack", &owner, false).unwrap();
        tokens::mint("push-ack", "tok-push", owner, None, None).unwrap();
        let blob = store::put_object(store::ObjectType::Blob, b"pushed");
        let authority = Rc::new(Flaky::default());
        to_authority::set_test_side(Some(authority.clone()));
        let before = tenancy::balance(&owner);

        // The charge is not answered: the push is refused with nothing
        // ingested, and the pusher is told to push again.
        authority.fail.set(Some(Failure::NotDelivered("stopped".into())));
        let report = String::from_utf8(push("push-ack", "tok-push", "refs/tags/one", &blob).body).unwrap();
        assert!(report.contains("could not be charged") && report.contains("push again"), "{report}");
        assert!(store::get_ref("push-ack", "refs/tags/one").is_none());
        assert_eq!(tenancy::balance(&owner), before, "a charge that never ran");

        // Answered: charged, and applied.
        let report = String::from_utf8(push("push-ack", "tok-push", "refs/tags/one", &blob).body).unwrap();
        assert!(report.contains("ok refs/tags/one"), "{report}");
        assert!(store::get_ref("push-ack", "refs/tags/one").is_some());
        let charged = before - tenancy::balance(&owner);
        assert!(charged > 0);

        // The writers changed while the charge was in flight: the token is
        // checked again after it, and the push is refused -- charged, as a
        // refused pack is.
        authority.drop_writers.set(true);
        let report = String::from_utf8(push("push-ack", "tok-push", "refs/tags/two", &blob).body).unwrap();
        assert!(report.contains("no longer authorizes"), "{report}");
        assert!(store::get_ref("push-ack", "refs/tags/two").is_none());
        assert_eq!(tenancy::balance(&owner), before - 2 * charged);
        to_authority::set_test_side(None);
    }
}

// The approvals, followed across the cut (phase 3, step 9): a ballot at
// the authority writes the approved-set mirror; the git side follows it
// and hands the served commit's job back through the outbox; the
// authority's intake (deploy::accept) queues it or not.

/// A commit holding `app.wasm`, on top of `parent`, as the repo's new
/// branch tip.
fn push_wasm(repo: &str, wasm: &[u8], parent: Option<store::Oid>) -> store::Oid {
    store::commit_file_for_tests(repo, "app.wasm", wasm, parent)
}

/// A ballot that moves what a votes-gated repo serves queues the served
/// commit's deploy, once: a ballot while it waits queues nothing more, a
/// ballot after it failed queues it again, and a ballot once the app runs
/// it queues nothing. A policy change that moves the site moves the app
/// with it.
#[test]
fn a_ballot_queues_the_served_commits_deploy_once() {
    sides();
    set_test_now(T0);
    let (owner, voter) = (Principal::from_slice(&[31; 8]), Principal::from_slice(&[32; 8]));
    tenancy::credit(&owner, 10_000_000_000);
    tenancy::create_repo("follow", &owner, false).unwrap();
    tenancy::add_member("follow", &owner, false, voter, Role::Voter).unwrap();
    configs::set_wasm("follow", Principal::from_slice(&[33; 8]).to_text(), "app.wasm".into()).unwrap();
    let cfg = configs::get_wasm("follow").unwrap();
    let c1 = push_wasm("follow", b"one", None);
    let c2 = push_wasm("follow", b"two", Some(c1));
    let (h1, h2) = (store::oid_hex(&c1), store::oid_hex(&c2));
    let status = |commit: &str, ok: bool| deploy::DeployStatus {
        commit: commit.into(),
        ok,
        message: if ok { "installed".into() } else { "install_code failed".into() },
        wasm_len: 0,
        wasm_sha256: String::new(),
    };

    tenancy::set_required_votes("follow", &owner, false, 1).unwrap();
    assert!(crate::site::served_commit("follow").is_err());
    assert!(!deploy::in_flight("follow", &h1) && !deploy::in_flight("follow", &h2));

    // c1 approved below the tip: served, and queued.
    tenancy::cast_ballot("follow", &owner, &h1, tenancy::Vote::Approve, None).unwrap();
    assert_eq!(crate::site::served_commit("follow").unwrap(), c1);
    assert!(deploy::in_flight("follow", &h1));
    let queued = deploy::queue_len();
    // A second ballot on it while it waits: nothing more.
    tenancy::cast_ballot("follow", &voter, &h1, tenancy::Vote::Approve, None).unwrap();
    assert_eq!(deploy::queue_len(), queued);

    // The deploy ran and failed: the next ballot, whatever it says, queues
    // it again, so voters can get the app back in step with the site.
    deploy::clear_queue_for_tests();
    deploy::record_for_tests("follow", &cfg, &status(&h1, false));
    tenancy::cast_ballot("follow", &voter, &h1, tenancy::Vote::Reject, None).unwrap();
    assert_eq!(crate::site::served_commit("follow").unwrap(), c1);
    assert!(deploy::in_flight("follow", &h1), "retried");

    // It installed: a ballot queues nothing.
    deploy::clear_queue_for_tests();
    deploy::record_for_tests("follow", &cfg, &status(&h1, true));
    tenancy::cast_ballot("follow", &voter, &h1, tenancy::Vote::Approve, None).unwrap();
    assert!(!deploy::in_flight("follow", &h1), "the app runs it");

    // The tip approved: the site moves up, and the app follows.
    tenancy::cast_ballot("follow", &owner, &h2, tenancy::Vote::Approve, None).unwrap();
    assert_eq!(crate::site::served_commit("follow").unwrap(), c2);
    assert!(deploy::in_flight("follow", &h2));
    // Its approval withdrawn: both roll back to c1, which is live, so
    // nothing is queued for it.
    deploy::clear_queue_for_tests();
    tenancy::cast_ballot("follow", &owner, &h2, tenancy::Vote::Reject, None).unwrap();
    assert_eq!(crate::site::served_commit("follow").unwrap(), c1);
    assert!(!deploy::in_flight("follow", &h1) && !deploy::in_flight("follow", &h2));

    // Votes no longer required: the tip is served and, never having
    // deployed, queued -- through the policy's write, with nobody asking.
    tenancy::set_required_votes("follow", &owner, false, 0).unwrap();
    assert_eq!(crate::site::served_commit("follow").unwrap(), c2);
    assert!(deploy::in_flight("follow", &h2));
}

/// The app and the site can part without a failed deploy: an approval
/// withdrawn while its install runs rolls the site back, the rollback's
/// job is dropped as live (the install has not finished), and then the
/// install finishes. The next ballot brings the app back: the authority
/// says what runs, the git side sees that is not what it serves, and the
/// served commit's job is queued. A ballot while they agree queues nothing.
#[test]
fn a_ballot_brings_the_app_back_to_the_site_after_a_withdrawn_install() {
    sides();
    set_test_now(T0);
    let (owner, voter) = (Principal::from_slice(&[34; 8]), Principal::from_slice(&[35; 8]));
    tenancy::credit(&owner, 10_000_000_000);
    tenancy::create_repo("parted", &owner, false).unwrap();
    tenancy::add_member("parted", &owner, false, voter, Role::Voter).unwrap();
    configs::set_wasm("parted", Principal::from_slice(&[36; 8]).to_text(), "app.wasm".into()).unwrap();
    let cfg = configs::get_wasm("parted").unwrap();
    let c1 = push_wasm("parted", b"one", None);
    let c2 = push_wasm("parted", b"two", Some(c1));
    let (h1, h2) = (store::oid_hex(&c1), store::oid_hex(&c2));
    let installed = |commit: &str| deploy::DeployStatus {
        commit: commit.into(),
        ok: true,
        message: "installed".into(),
        wasm_len: 0,
        wasm_sha256: String::new(),
    };
    tenancy::set_required_votes("parted", &owner, false, 1).unwrap();

    // c1 approved, deployed, running; then c2 approved: queued.
    tenancy::cast_ballot("parted", &owner, &h1, tenancy::Vote::Approve, None).unwrap();
    deploy::clear_queue_for_tests();
    deploy::record_for_tests("parted", &cfg, &installed(&h1));
    tenancy::cast_ballot("parted", &owner, &h2, tenancy::Vote::Approve, None).unwrap();
    assert!(deploy::in_flight("parted", &h2));
    // c2's install is running when its approval is withdrawn: the site
    // rolls back to c1, which is live, so nothing is queued for it.
    deploy::clear_queue_for_tests();
    tenancy::cast_ballot("parted", &owner, &h2, tenancy::Vote::Reject, None).unwrap();
    assert_eq!(crate::site::served_commit("parted").unwrap(), c1);
    assert!(!deploy::in_flight("parted", &h1));
    // The install finishes: the app runs c2, the site serves c1.
    deploy::record_for_tests("parted", &cfg, &installed(&h2));
    assert_eq!(deploy::running("parted").as_deref(), Some(h2.as_str()));
    // Any ballot: the served commit's job is queued again.
    tenancy::cast_ballot("parted", &voter, &h1, tenancy::Vote::Approve, None).unwrap();
    assert!(deploy::in_flight("parted", &h1), "the app follows the site back");
    // It installed: the app and the site agree, and a ballot queues nothing.
    deploy::clear_queue_for_tests();
    deploy::record_for_tests("parted", &cfg, &installed(&h1));
    tenancy::cast_ballot("parted", &voter, &h1, tenancy::Vote::Reject, None).unwrap();
    assert!(!deploy::in_flight("parted", &h1));
}

/// The git side answers for its own tenants' calls by what the authority
/// has written to it: a repo's owner has standing, a stranger none.
#[test]
fn a_tenants_call_is_taken_from_one_it_could_be_for() {
    sides();
    set_test_now(T0);
    let (owner, stranger) = (Principal::from_slice(&[41; 8]), Principal::from_slice(&[42; 8]));
    tenancy::credit(&owner, 10_000_000_000);
    tenancy::create_repo("ingress-own", &owner, false).unwrap();
    let arg = candid::encode_args(("ingress-own",)).unwrap();
    for method in ["create_push_token"] {
        assert_eq!(ic_git_common::ingress::take(&crate::Ingress, method, &owner, &arg), Ok(()), "{method}");
        assert!(ic_git_common::ingress::take(&crate::Ingress, method, &stranger, &arg).is_err(), "{method}");
    }
}

/// The filter takes a push with a token that authorizes it and nothing
/// else sent to `http_request_update`, whatever its size.
#[test]
fn a_push_is_taken_at_ingress_with_its_token_only() {
    use base64::Engine;
    sides();
    set_test_now(T0);
    let owner = Principal::from_slice(&[31; 8]);
    // Two repos, and a push of 1.9 MB paid for.
    tenancy::credit(&owner, 30_000_000_000);
    tenancy::create_repo("ingress-a", &owner, false).unwrap();
    tenancy::create_repo("ingress-b", &owner, false).unwrap();
    tokens::mint("ingress-a", "tok-ingress", owner, None, None).unwrap();
    let basic = |token: &str| format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("ic:{token}")));
    let sent = |method: &str, url: &str, auth: Option<String>| {
        let req = ic_dev_kit_rs::http::HttpRequest {
            method: method.into(),
            url: url.into(),
            headers: auth.into_iter().map(|a| ("Authorization".to_string(), a)).collect(),
            body: vec![7; 1_900_000],
        };
        crate::push_at_ingress(&candid::encode_one(&req).unwrap())
    };
    assert_eq!(sent("POST", "/ingress-a.git/git-receive-pack", Some(basic("tok-ingress"))), Ok(()));
    // At a host that is no site's domain, as at the canister's own.
    let at = |host: &str| {
        let req = ic_dev_kit_rs::http::HttpRequest {
            method: "POST".into(),
            url: "/ingress-a.git/git-receive-pack".into(),
            headers: vec![("Host".into(), host.into()), ("Authorization".into(), basic("tok-ingress"))],
            body: vec![7; 1_900_000],
        };
        crate::push_at_ingress(&candid::encode_one(&req).unwrap())
    };
    assert_eq!(at("34koz-jyaaa-aaaab-ahejq-cai.icp0.io"), Ok(()), "at the canister's own host");
    // At a domain no site holds nothing of the canister is served, a push
    // included (site::HostOf::Unheld). Until 2026-12 it was taken in there
    // as at the canister's own host.
    assert!(at("www.example.com").unwrap_err().contains("only a push comes here"));
    // At a site's domain, where http_request_update refuses every push
    // before it is charged: not taken in. Until 2026-11 it was, and its
    // token's holder could send 2 MiB of it for nothing.
    crate::site::set_config("ingress-b", "index.html".into()).unwrap();
    crate::site::set_domains("ingress-b", vec!["www.example.com".into()], vec!["www.example.com".into()]).unwrap();
    let e = at("www.example.com").unwrap_err();
    assert!(e.contains("only a push comes here"), "{e}");
    assert_eq!(at("WWW.Example.com:443"), at("www.example.com"), "as the update reads the Host");
    // No token, one that is no token, and one for another repo.
    for auth in [None, Some(basic("tok-none")), Some("Bearer tok-ingress".to_string())] {
        let e = sent("POST", "/ingress-a.git/git-receive-pack", auth).unwrap_err();
        assert!(e.contains("push token required"), "{e}");
    }
    assert!(sent("POST", "/ingress-b.git/git-receive-pack", Some(basic("tok-ingress"))).is_err());
    // Anything but a push, token or not.
    for (method, url) in [("POST", "/ingress-a.git/git-upload-pack"), ("GET", "/ingress-a.git/git-receive-pack"), ("GET", "/api/repos"), ("POST", "/")] {
        let e = sent(method, url, Some(basic("tok-ingress"))).unwrap_err();
        assert!(e.contains("only a push comes here"), "{method} {url}: {e}");
    }
    // An expired token, and one whose minter no longer writes.
    set_test_now(T0 + 366 * 86_400 * 1_000_000_000);
    assert!(sent("POST", "/ingress-a.git/git-receive-pack", Some(basic("tok-ingress"))).is_err());
    assert!(crate::push_at_ingress(b"not candid").is_err());
}
