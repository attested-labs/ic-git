//! ic-git: a git smart-HTTP remote on an Internet Computer canister.
//!
//! See ../../ARCHITECTURE.md. Current state: milestone 1 (object store +
//! refs + admin API) plus the info/refs advertisement, so `git ls-remote`
//! works against seeded repos. upload-pack / receive-pack are stubs.

// The compiler crate's modules, under the names this crate has always used.
use ic_git_compiler::{compile, interp, lang};
// The shared crate, at the paths every module already names (crate::kv, ...).
use ic_git_common::httpjson::git_response;
use ic_git_common::{clock, httpjson, ingress, kv};
// The git side (crates/git), likewise.
use ic_git_git::{api, certify, jobs, mirror, outbox, pack, pulls, receive, signed_push, site, smart_http, store, to_authority, tokens, transfer};
use ic_git_git::mirror::Charged;
// The authority (crates/authority), likewise.
use ic_git_authority::{api_authority, apps, configs, deploy, evm, feed, fleet, for_git, gas, icp, ledger, mirrors, names, own_records, provenance, refill, sol, tenancy, to_git};
use ic_git_types::authority_side::Event;
#[cfg(test)]
mod both_sides;
mod consent;
#[cfg(test)]
mod fixtures;

use base64::Engine;
use ic_dev_kit_rs::auth;
use ic_dev_kit_rs::http::{
    self, HttpRequest, HttpResponse, StreamingCallback, StreamingCallbackHttpResponse,
    StreamingCallbackToken, StreamingStrategy,
};
use smart_http::Service;

// --- lifecycle --------------------------------------------------------------

/// Each side reaches the other only through its interface (the
/// authority's to_git.rs, the git side's to_authority.rs); in this one
/// canister, each is the other crate itself. Done first in init and
/// post_upgrade, before anything can ask. The git side's operator rule is
/// this canister's one rule (`is_operator`).
fn install_sides() {
    static GIT: ic_git_git::for_authority::Git = ic_git_git::for_authority::Git { is_operator };
    to_git::install(&GIT);
    to_authority::install(&for_git::Authority);
}

#[ic_cdk::init]
fn init() {
    install_sides();
    auth::init_with_caller();
    store::init_schema_version();
    tenancy::arm_rent_timer();
    refill::arm_timer();
    arm_push_cert_seed();
    feed::arm_governor_timer();
    // A new canister has no mirror to bring up to covers: none is marked
    // at its first upgrade (mirrors::mark_covers_once).
    mirrors::mark_covers_once();
    certify::rebuild(certify::IN_UPGRADE);
}

#[ic_cdk::pre_upgrade]
fn pre_upgrade() {
    kv::save_auth_snapshot(auth::save_to_bytes());
}

#[ic_cdk::post_upgrade]
fn post_upgrade() {
    install_sides();
    store::check_schema_version();
    auth::init_from_saved(kv::load_auth_snapshot());
    // Timers do not survive upgrades; re-arm the drain timer if the queue
    // (which does survive, in stable memory) still holds pending deploys.
    deploy::resume_pending();
    // What EVM transactions hold of tenants' gas balances: polled for
    // again, or given back if cut off before they were signed.
    evm::resume_gas_holds();
    tenancy::arm_rent_timer();
    refill::arm_timer();
    arm_push_cert_seed();
    feed::arm_governor_timer();
    // The first upgrade to a build with covers marks every payer's, and
    // every push policy, which now names its payer (mirrors.rs).
    mirrors::mark_covers_once();
    // What the sides have not yet told each other (phase 3, step 8): the
    // mirrors marked before the upgrade, and the git side's outbox. Both
    // survive in stable memory; their timers do not.
    mirrors::resume();
    outbox::resume();
    // The certification tree is heap state: from stable memory again,
    // as far as this message's budget goes, and the rest in their own.
    certify::rebuild(certify::IN_UPGRADE);
    // Each site host runs the module this build carries, and has its copy.
    ic_git_git::site_hosts::resume();
}

// --- HTTP: git smart-HTTP endpoints -----------------------------------------

enum Route {
    /// GET /<repo>.git/info/refs?service=<service>
    InfoRefs { repo: String, service: Service },
    /// POST /<repo>.git/<service> (upload-pack is a query; receive-pack
    /// mutates and upgrades to http_request_update)
    Rpc { repo: String, service: Service },
    /// GET /site/<repo>/<path>: a committed static bundle (see site.rs);
    /// or GET /<path> with a site's own domain as the Host.
    Site { repo: String, path: String },
    /// GET /site/<repo> and the rest of the `/site` family on the
    /// canister's own host (`site::serve_url`).
    SiteUrl { path: String },
    /// GET /.well-known/ic-domains: the domains the sites here are served
    /// at, for the boundary nodes (docs/TENANCY.md, "Custom domains").
    Domains,
    /// GET /api/...: read-only JSON for the repo browser (see api.rs).
    Api { url: String },
    /// GET /feed (ic-git itself) or /feed/<repo>: Atom (see feed.rs).
    Feed { repo: Option<String> },
    Index,
    NotFound,
}

fn route(req: &HttpRequest) -> Route {
    let path = http::extract_path(&req.url);
    // A site's pages, and the domains file, are found by the path the
    // verifying gateway checks their certificates at: percent-decoded
    // (site::request_path). Git and /api read the path as sent.
    let site_path = site::request_path(&req.url);
    // On every host, a site's own domains included: whichever URL the
    // boundary nodes read it at, the list is the whole canister's.
    // A read is GET or HEAD: the certified answers (certify.rs) are the
    // same for both, and a HEAD answered otherwise would fail the
    // gateway's check against the entry at its URL.
    let read = req.method == "GET" || req.method == "HEAD";
    if site_path == "/.well-known/ic-domains" {
        return if read { Route::Domains } else { Route::NotFound };
    }
    // A site at its own domain: the whole origin is the site, from its
    // root, and nothing else of this canister is reached there. At a
    // domain no site holds, nothing at all (site::HostOf::Unheld).
    match site::host_of(http::get_header(&req.headers, "host")) {
        site::HostOf::Site(repo) => {
            if !read {
                return Route::NotFound;
            }
            return Route::Site {
                repo,
                path: site::domain_path(&site_path).to_string(),
            };
        }
        site::HostOf::Unheld => return Route::NotFound,
        site::HostOf::Canister => {}
    }
    if path == "/" {
        return Route::Index;
    }
    if path.starts_with("/api/") {
        return if req.method == "GET" {
            Route::Api { url: req.url.clone() }
        } else {
            Route::NotFound
        };
    }
    if path == "/feed" || path.starts_with("/feed/") {
        if req.method != "GET" {
            return Route::NotFound;
        }
        let repo = path["/feed".len()..].trim_matches('/');
        return Route::Feed {
            repo: (!repo.is_empty()).then(|| repo.to_string()),
        };
    }
    // `/site` and everything under it is a site's, the repo's name
    // included when it is empty: the answer for no such site is one
    // certified 404 (certify.rs), and the gateway holds that path family
    // to it.
    if site::site_path(&site_path).is_some() {
        if !read {
            return Route::NotFound;
        }
        return Route::SiteUrl { path: site_path.into_owned() };
    }
    let Some((repo, rest)) = path
        .strip_prefix('/')
        .and_then(|p| p.split_once(".git/"))
    else {
        return Route::NotFound;
    };
    let repo = repo.to_string();
    match (req.method.as_str(), rest) {
        ("GET", "info/refs") => {
            let service = http::extract_query_params(&req.url)
                .get("service")
                .and_then(|s| Service::from_name(s));
            match service {
                Some(service) => Route::InfoRefs { repo, service },
                None => Route::NotFound, // dumb-protocol clients: unsupported
            }
        }
        ("POST", rpc) => match Service::from_name(rpc) {
            Some(service) => Route::Rpc { repo, service },
            None => Route::NotFound,
        },
        _ => Route::NotFound,
    }
}

/// What a Basic-auth push token grants, if the header carries one, the
/// token has not expired, and its minter may still write to the repo: the
/// repo, and the SSH key a push must be signed with if the token is bound.
fn push_grant(headers: &[(String, String)]) -> Option<tokens::Grant> {
    let token = presented_token(headers)?;
    tokens::authorize_if(&token, |repo, minter| mirror::may_write(repo, minter, is_operator(minter)).is_ok())
}

/// Whether this message came through the ingress filter
/// (ic_git_common::ingress::taken_in). Natively (tests), as a test says.
#[cfg(target_arch = "wasm32")]
fn taken_in() -> bool {
    ingress::taken_in(&caller())
}

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    /// Natively (tests): whether the push in hand came from a canister.
    pub(crate) static FROM_CANISTER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(not(target_arch = "wasm32"))]
fn taken_in() -> bool {
    !FROM_CANISTER.with(|c| c.get())
}

/// The push token a Basic-auth header carries, whatever it authorizes.
fn presented_token(headers: &[(String, String)]) -> Option<String> {
    let value = http::get_header(headers, "authorization")?;
    let b64 = value.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    let creds = String::from_utf8(decoded).ok()?;
    // Username is ignored; the password slot carries the token.
    Some(creds.split_once(':').map(|(_, p)| p).unwrap_or(&creds).to_string())
}

fn push_authorized(repo: &str, headers: &[(String, String)]) -> Option<tokens::Grant> {
    push_grant(headers).filter(|g| g.repo == repo)
}

/// 401 challenge that makes git retry with credentials.
fn unauthorized() -> HttpResponse {
    HttpResponse {
        status_code: 401,
        headers: vec![
            (
                "WWW-Authenticate".to_string(),
                "Basic realm=\"ic-git\"".to_string(),
            ),
            ("Content-Type".to_string(), "text/plain".to_string()),
        ],
        body: b"push token required\n".to_vec(),
        upgrade: None,
        streaming_strategy: None,
    }
}

#[ic_cdk::query]
fn http_request(req: HttpRequest) -> HttpResponse {
    let mut res = routed(&req);
    // With the certificate the gateway verifies it by (certify.rs): by
    // the path, and at a site's own domain by the Host and the method
    // too. Nothing is declared uncertified: an answer with no entry of
    // its own (the API, the git protocol) fails the verifying gateway's
    // check, and is read at the raw host.
    certify::attach(
        &req.url,
        http::get_header(&req.headers, "host"),
        &req.method,
        http::get_header(&req.headers, "range"),
        &mut res,
    );
    res
}

fn chunk_asked(req: &HttpRequest) -> usize {
    site::chunk_asked(http::get_header(&req.headers, "range"))
}

fn routed(req: &HttpRequest) -> HttpResponse {
    match route(req) {
        // head_target doubles as the repo-existence probe: one REPOS read.
        Route::InfoRefs { repo, service } => match store::head_target(&repo) {
            None => git_response(404, "text/plain", b"no such repo\n".to_vec()),
            Some(_) if service == Service::ReceivePack && push_authorized(&repo, &req.headers).is_none() => {
                unauthorized()
            }
            Some(head) => {
                // A repo nobody will pay a push to, or a git side frozen
                // for its move, said where git shows it ("remote: ..."):
                // the push would not be taken in.
                if service == Service::ReceivePack {
                    if let Err(e) = transfer::check_unfrozen().and_then(|()| mirror::payable(&repo, 0)) {
                        return git_response(403, "text/plain", format!("{e}\n").into_bytes());
                    }
                }
                git_response(
                    200,
                    &format!("application/x-{}-advertisement", service.name()),
                    smart_http::advertisement(&repo, service, &head),
                )
            }
        },
        // Mutating: hand off to http_request_update via the gateway.
        Route::Rpc {
            service: Service::ReceivePack,
            ..
        } => http::upgrade_response(),
        Route::Rpc { repo, .. } => upload_pack(&repo, &req.body),
        // A file past one answer's size is answered in chunks, each to the
        // request that names it by its Range (site.rs `chunk_asked`).
        Route::Site { repo, path } => site::serve_at_domain_chunk(&repo, &path, chunk_asked(req)),
        Route::SiteUrl { path } => site::serve_url_chunk(&path, chunk_asked(req)).unwrap_or_else(site::not_found),
        Route::Domains => site::domains_response(),
        Route::Api { url } => api_route(&url),
        Route::Feed { repo } => {
            let host = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.as_str());
            feed::serve(repo.as_deref(), host)
        }
        // The one index both builds serve (site.rs): it is certified beside
        // a domain's root, so it has one text.
        Route::Index => site::index_response(),
        Route::NotFound => site::not_found(),
    }
}

/// POST /<repo>.git/git-upload-pack: maps pack.rs's semantic reply onto the
/// HTTP envelope (status, content-type, streaming).
fn upload_pack(repo: &str, body: &[u8]) -> HttpResponse {
    const RESULT_CT: &str = "application/x-git-upload-pack-result";
    if !store::repo_exists(repo) {
        return git_response(404, "text/plain", b"no such repo\n".to_vec());
    }
    let req = match pack::parse_request(body) {
        Ok(req) => req,
        Err(e) => return git_response(400, "text/plain", format!("error: {e}\n").into_bytes()),
    };
    match pack::respond(&req) {
        Err(e) => git_response(500, "text/plain", format!("error: {e}\n").into_bytes()),
        Ok(pack::UploadPackReply::Negotiating(body)) => git_response(200, RESULT_CT, body),
        Ok(pack::UploadPackReply::Pack(body)) if body.len() <= pack::STREAM_CHUNK => {
            git_response(200, RESULT_CT, body)
        }
        Ok(pack::UploadPackReply::Pack(mut body)) => {
            body.truncate(pack::STREAM_CHUNK);
            git_response(200, RESULT_CT, body).with_streaming_strategy(
                StreamingStrategy::Callback {
                    callback: StreamingCallback::new(
                        ic_cdk::api::canister_self(),
                        "http_request_streaming_callback".to_string(),
                    ),
                    token: pack::stream_token(&req, 1),
                },
            )
        }
    }
}

#[ic_cdk::query]
fn http_request_streaming_callback(token: StreamingCallbackToken) -> StreamingCallbackHttpResponse {
    match pack::next_chunk(&token) {
        Ok(chunk) => chunk,
        Err(e) => ic_cdk::trap(format!("streaming callback: {e}")),
    }
}

#[ic_cdk::update]
async fn http_request_update(req: HttpRequest) -> HttpResponse {
    match route(&req) {
        Route::Rpc {
            service: Service::ReceivePack,
            repo,
        } => {
            if !store::repo_exists(&repo) {
                return git_response(404, "text/plain", b"no such repo\n".to_vec());
            }
            // A token that was never this repo's, or long since stopped
            // authorizing, carried no push the filter took in: refused, and
            // nothing charged (tokens::lately_of).
            if !presented_token(&req.headers).is_some_and(|t| tokens::lately_of(&t, &repo)) {
                return unauthorized();
            }
            // Whether the push came through the filter, which took it in on
            // its payer's cover, and cost this canister its ingress. A
            // canister's call did not: refused because its token no longer
            // authorizes, or at its hold, it is charged nothing, or anyone
            // who once held a token could charge its repo by calling. (On a
            // token that authorizes, its refusals are charged as any
            // writer's push is: its token's holder may push.)
            let taken_in = taken_in();
            // Refusals are a 200 report-status naming each ref
            // (receive::refuse): git drops the body of a non-200 reply and
            // shows only the status code.
            const RESULT: &str = "application/x-git-receive-pack-result";
            let request = receive::parse_request(&req.body);
            // Frozen for the move (transfer.rs): refused before anything
            // is charged, naming the cut. The pusher could not know, and
            // the filter refuses it too.
            if let Err(e) = transfer::check_unfrozen() {
                return git_response(200, RESULT, receive::refuse(&request, &e));
            }
            // Paid for, as far as this side has heard (mirror::hold): the
            // ingress filter asked the same, and this holds the fee against
            // the payer's cover while the authority is asked, so another
            // push meanwhile is not paid from it too. Refused here, its
            // pack is never read. Taken in, it was on a cover other pushes
            // have spent since (sent together, all of them passing the
            // filter on the cover as it was): it is charged as refused,
            // what the balance holds up to its fee, so a burst costs its
            // payer the cover and not one small push.
            let body_len = req.body.len() as u64;
            let hold = match mirror::hold(&repo, body_len) {
                Ok(hold) => hold,
                Err(e) => {
                    if taken_in {
                        charge_request(&repo, Charged { bytes: body_len, read: 0, job: 0 }, mirror::hold_refused(&repo, body_len)).await;
                    }
                    return git_response(200, RESULT, receive::refuse(&request, &e));
                }
            };
            // From here a push refused is charged for its request's bytes,
            // which its payer's cover was found to pay for: this canister
            // paid to take the message in, and the filter took it on that
            // cover (since 2026-11; until then a push refused before the
            // charge cost its payer nothing, and a writer could send 2 MiB
            // of it as often as they liked).
            //
            // A token that authorized when the filter took the push in, and
            // no longer does (revoked, expired, its minter no longer a
            // writer), is one of these: its holder could otherwise send a
            // burst of pushes, revoke the token, and repeat with another.
            let Some(grant) = push_authorized(&repo, &req.headers) else {
                match taken_in {
                    true => charge_request(&repo, Charged { bytes: body_len, read: 0, job: 0 }, hold).await,
                    false => hold.settle(None),
                }
                return unauthorized();
            };
            // An unparseable request is refused as it is: judging it as
            // "unsigned" would tell a bound token's pusher to sign a push
            // that may already be signed.
            let parsed = match &request {
                Ok(r) => r,
                Err(e) => {
                    charge_request(&repo, Charged { bytes: body_len, read: 0, job: 0 }, hold).await;
                    return git_response(200, RESULT, receive::refuse(&request, e));
                }
            };
            // Key-bound tokens and repos that require them (signed_push.rs):
            // the certificate is checked before the pack is read. The clock
            // is the one the advertisement's nonce was issued by.
            let now_s = crate::clock::now_ns() / 1_000_000_000;
            let required = mirror::requires_signed_push(&repo);
            if let Err(e) = signed_push::check(&repo, grant.key.as_deref(), parsed.cert.as_ref(), required, now_s) {
                charge_request(&repo, Charged { bytes: body_len, read: 0, job: 0 }, hold).await;
                return git_response(200, RESULT, receive::refuse(&request, &e));
            }
            // The pack is read, and each command checked against it and the
            // store, before the push is charged, and stored after: its
            // deltas are resolved here, so the charge is for what it will
            // store, or for the reading and checking when that cost more
            // (Cover::charge). The work goes on only as far as its payer's
            // cover pays for what it would then be charged (Hold::check),
            // and never past what one message holds
            // (pack::MAX_READ_INSTRUCTIONS): work that ran out of
            // instructions would trap, undoing its charge, and this
            // canister would have paid for all of it. A push refused while
            // it is read, or whose pack cannot be read, is charged for its
            // bytes and its read: reading it was the work.
            let mut check = |p: pack::Progress| hold.check(body_len, p.stored_bytes, p.instructions);
            let checked = match receive::prepare(&repo, parsed, &req.body, &mut check) {
                Ok(p) => p,
                Err((report, instructions)) => {
                    let read = receive::read_cycles(instructions);
                    charge_request(&repo, Charged { bytes: body_len, read, job: 0 }, hold).await;
                    return git_response(200, RESULT, report);
                }
            };
            let read = receive::read_cycles(checked.instructions());
            // A push that moves the deploy branch of a repo with a deploy
            // config pays to carry its tip's deploy job to the authority
            // (Cover::charge_job): built from what the push brings, now,
            // or with votes required once the tip is approved, and read,
            // proved and sent from here. Until 2026-12 nobody paid for
            // that (an audit high). The job was measured in the read, and
            // its measurement is in `read`. A cover that does not pay for
            // it refuses the push, charged as an unreadable pack is.
            let charged = Charged {
                bytes: receive::billed_bytes(&req.body, &checked),
                read,
                job: checked.job(),
            };
            if let Err(e) = hold.covers(charged) {
                charge_request(&repo, Charged { bytes: body_len, read, job: 0 }, hold).await;
                return git_response(200, RESULT, receive::refuse(&request, &e));
            }
            // Held at what it is to be charged while the authority is asked.
            hold.raise(charged);
            // Tenancy: the owner pays for the push before anything is
            // stored. The authority is asked and waited for. A charge it
            // did not answer refuses the push, and the pusher tries again:
            // a lost answer may have charged this one (section 4), and the
            // cover the authority writes next counts it.
            match to_authority::charge_push(&repo, charged, false, hold.payer()).await {
                Ok(Ok(())) => hold.settle(Some(charged)),
                Ok(Err(e)) => {
                    // Refused (what this side last heard of the balance
                    // was more than it holds, or the repo fell behind on
                    // rent): the pack was read all the same, and is
                    // charged as an unreadable pack is, for its request's
                    // bytes and its read, up to what the balance holds.
                    charge_request(&repo, Charged { bytes: body_len, read, job: 0 }, hold).await;
                    return git_response(200, RESULT, receive::refuse(&request, &e));
                }
                Err(f) => {
                    // It may have been charged: the fee stays held until the
                    // hold lapses (Hold::keep), and the next cover counts
                    // the charge if it was made.
                    hold.keep();
                    let e = format!("the push could not be charged ({f}); push again");
                    return git_response(200, RESULT, receive::refuse(&request, &e));
                }
            }
            // Here the charge is no call (both sides are this canister), so
            // nothing has yet ended the message, and a trap from here on,
            // in work the read left no room for, would undo the charge
            // with the rest. A call to itself commits the charge, and the
            // push goes on in a message of its own, as in the git canister.
            // A call that could not be made committed nothing: the push
            // stops here, charged (as one that stores its bytes, which rent
            // then counts though nothing was stored; rare: the canister's
            // cycles or its queue to itself would have to be short).
            if let Err(e) = commit_so_far().await {
                let e = format!("the push was charged, and could not go on ({e}); push again");
                return git_response(200, RESULT, receive::refuse(&request, &e));
            }
            // An operator may have frozen the git side while the authority
            // answered: the push must not move the store being exported.
            if let Err(e) = transfer::check_unfrozen() {
                return git_response(200, RESULT, receive::refuse(&request, &e));
            }
            // The writers, and whether pushes must be signed, may have
            // changed while the authority answered: both are read again.
            let Some(grant) = push_authorized(&repo, &req.headers) else {
                let e = "the token no longer authorizes pushes to this repo";
                return git_response(200, RESULT, receive::refuse(&request, e));
            };
            let required = mirror::requires_signed_push(&repo);
            if let Err(e) = signed_push::check(&repo, grant.key.as_deref(), parsed.cert.as_ref(), required, now_s) {
                return git_response(200, RESULT, receive::refuse(&request, &e));
            }
            let tip_before = store::head_target(&repo).and_then(|b| store::get_ref(&repo, &b));
            let Ok(request) = request else { unreachable!("an unparseable request was refused above") };
            let outcome = receive::handle(&repo, request, checked);
            // A votes-gated repo's feed tells of a tip nobody approved: the
            // authority hears of the push through the outbox. Only a gated
            // repo's (the approved-set mirror says which), since the feed
            // has nothing to say of the others.
            if let Some(branch) = store::head_target(&repo) {
                if let Some(tip) = store::get_ref(&repo, &branch) {
                    if tip_before.as_ref() != Some(&tip) && mirror::approved(&repo).is_some() {
                        let event = Event::Pushed {
                            repo: repo.clone(),
                            branch,
                            tip_before: tip_before.as_ref().map(store::oid_hex),
                            tip: store::oid_hex(&tip),
                        };
                        outbox::send(outbox::Outgoing::Notify { event }).await;
                    }
                }
            }
            // m4: if the push moved the deploy branch and a deploy is
            // configured, hand the authority a job and return. The compile +
            // validate + install_code runs from a timer, off the push path
            // (see deploy::accept). Outcome is readable via get_deploy_status.
            if let Some(commit) = outcome.deploy_commit {
                jobs::submit(&repo, &commit).await;
            }
            // A push never approves anything, but it moves the tip the
            // approval walk starts from (a force push can drop the served
            // commit off the branch).
            jobs::follow_approvals(&repo, None).await;
            git_response(200, RESULT, outcome.report)
        }
        _ => git_response(404, "text/plain", b"not found\n".to_vec()),
    }
}

/// Commit what the message has done so far: awaiting a call that went out
/// ends its first part, and the call (`commit`) does nothing, so its
/// answer, a reject included, does not matter. `Err` for a call that
/// never went out (the cycles to make it, or the queue to put it in, were
/// short), which committed nothing. Natively (tests) there is nothing to
/// commit.
async fn commit_so_far() -> Result<(), String> {
    #[cfg(target_arch = "wasm32")]
    {
        use ic_cdk::call::{Call, CallFailed};
        match Call::bounded_wait(ic_cdk::api::canister_self(), "commit").await {
            Ok(_) | Err(CallFailed::CallRejected(_)) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    Ok(())
}

/// Nothing, for `commit_so_far`: the filter takes no ingress of it (it
/// has no rule), so only this canister's own call comes here.
#[ic_cdk::update(hidden = true)]
fn commit() {}

/// Charge a push refused after it was taken in: for its request's bytes,
/// and the read of its pack if it was read, up to what its payer's
/// balance holds (`PushCharge::refused`). The push is refused either way.
///
/// The hold is raised to that charge before the authority is asked, as a
/// push read in full is held at its charge: while the answer is awaited
/// other pushes run, and a read the cover paid for, held at its request's
/// fee alone, would leave them the cover to read on again. It is settled
/// with what was charged, nothing when the authority refused; with no
/// answer it is kept until it lapses (Hold::keep), as the push's own
/// charge's is, since the charge may have been made, and the next cover
/// counts it if it was.
async fn charge_request(repo: &str, charged: Charged, hold: mirror::Hold) {
    hold.raise(charged);
    match to_authority::charge_push(repo, charged, true, hold.payer()).await {
        Ok(Ok(())) => hold.settle(Some(charged)),
        Ok(Err(_)) => hold.settle(None),
        Err(_) => hold.keep(),
    }
}

// --- candid admin API (milestone 1; guard = is_admin, see is_operator) ------

/// Anyone signed in with a funded account may create a repo and becomes its
/// owner; operators pay nothing. See tenancy.rs.
#[ic_cdk::update]
async fn create_repo(name: String) -> Result<(), String> {
    tenancy::create_repo(&name, &caller(), operator()).await
}

/// Canonical (inflated) object bytes: "<type> <len>\0" + content.
#[ic_cdk::query]
fn get_object(oid_hex: String) -> Option<Vec<u8>> {
    store::get_object(&store::parse_oid(&oid_hex).ok()?)
}

/// One page of the repair of stored streams git refuses (operators;
/// store::restream_page): from the first object with no oid, then after
/// the oid each page names as its `next`, until a page names none.
#[ic_cdk::update(guard = "is_admin")]
fn restream_objects(after: Option<String>) -> Result<store::Restreamed, String> {
    transfer::check_unfrozen()?;
    let after = after.map(|a| store::parse_oid(&a)).transpose()?;
    let mut more = || ic_cdk::api::instruction_counter() < store::RESTREAM_INSTRUCTIONS;
    Ok(store::restream_page(after.as_ref(), store::RESTREAM_PAGE, &mut more))
}

// --- the move to the git canister (docs/CANISTER_SPLIT.md, step 13) ---------
//
// The freeze, the paged export and its digest (ic_git_git::transfer). This
// build is the exporter: umobs, frozen, exports to the git canister at the
// cut, and what it holds stays in its stable memory for a rollback.

/// Freeze the git side (operators): pushes, push tokens, new repos, site
/// configs and the object admin calls are refused, naming the cut; reads
/// and the authority's own decisions go on.
#[ic_cdk::update(guard = "is_admin")]
fn freeze() -> Result<(), String> {
    transfer::freeze()
}

/// Thaw it (operators). The digest, if one was taken, is forgotten.
#[ic_cdk::update(guard = "is_admin")]
fn unfreeze() -> Result<(), String> {
    transfer::unfreeze()
}

#[ic_cdk::query]
fn frozen() -> bool {
    transfer::frozen()
}

/// What this canister holds in cycles (public, as on the authority and the
/// git canister: its controller is a governor). Here so that a rollback to
/// the one-canister build keeps the watch's view.
#[ic_cdk::query]
fn cycle_balance() -> u64 {
    u64::try_from(ic_cdk::api::canister_cycle_balance()).unwrap_or(u64::MAX)
}

/// How many sites the rebuild of the certification tree has yet to reach
/// (certify.rs): after an upgrade it goes on in messages of its own when
/// the sites are more than the upgrade's message holds, and a site it
/// has not reached has no entries: the verifying gateway refuses its
/// pages, which the raw host serves. 0 when every site is certified.
#[ic_cdk::query]
fn sites_to_certify() -> u64 {
    certify::sites_to_certify()
}

/// Name the one canister that may read the export besides operators
/// (operators): the git canister that imports it.
#[ic_cdk::update(guard = "is_admin")]
fn set_importer(importer: candid::Principal) -> Result<(), String> {
    transfer::set_importer(importer, ic_cdk::api::canister_self())
}

#[ic_cdk::query]
fn get_importer() -> Option<candid::Principal> {
    transfer::importer()
}

/// A page of every git-side record, in a fixed order (operators and the
/// importer; frozen only): from the beginning with no cursor, else from
/// where the last page said. An update call, so a canister that pulls the
/// pages gets what this one replied, through consensus.
#[ic_cdk::update]
fn export_page(cursor: Option<transfer::Cursor>) -> Result<transfer::Page, String> {
    transfer::may_export(&caller(), operator())?;
    transfer::export_page(cursor)
}

/// One step of the digest over the same records (operators and the
/// importer; frozen only): called until it says done. The cut proceeds
/// when the exporter's and the importer's digests agree.
#[ic_cdk::update]
fn digest_step() -> Result<transfer::Digest, String> {
    transfer::may_export(&caller(), operator())?;
    transfer::digest_step()
}

/// The digest so far, if one was started since the freeze.
#[ic_cdk::query]
fn get_digest() -> Option<transfer::Digest> {
    transfer::digest()
}

// --- admin allowlist management ---------------------------------------------
//
// The allowlist that guards the admin API is seeded with the principal that
// ran the first install and survives upgrades via the stable snapshot. Until
// these endpoints existed nothing could change it, so the canister's operator
// was permanently whoever deployed it -- a controller cutover could hand over
// the upgrade key but not the admin API. Controllers can already reinstall the
// canister, so they are trusted at least as much as an allowlisted principal;
// letting them manage the list makes the cutover a settings change.

/// The one operator rule, `tenancy::is_operator`: controllers and the admin
/// allowlist, never this canister. `operator()` and the `is_admin` guard
/// apply it to the caller; the push-token checks apply it to a token's
/// minter; tenancy applies it to a repo's owner to decide who pays.
fn is_operator(p: &candid::Principal) -> bool {
    tenancy::is_operator(p)
}

/// Guard: the caller is an operator (`is_operator`).
fn is_admin() -> Result<(), String> {
    let c = caller();
    if is_operator(&c) {
        Ok(())
    } else {
        Err(format!("{c} is not an operator (a controller or on the admin allowlist)"))
    }
}

fn caller() -> candid::Principal {
    ic_cdk::api::msg_caller()
}

/// Operators (`is_operator`) may act on any repo and pay nothing; everyone
/// else is a tenant.
fn operator() -> bool {
    is_operator(&caller())
}

// --- the ingress filter (ic_git_common::ingress) ------------------------------

/// Which signed messages this canister takes in, before it pays for them:
/// each method by its rule, and a push only with a push token. It guards
/// cycles, not access: every method checks its caller as before, and a
/// canister's call never comes through here. A refusal traps, so the
/// caller reads why.
#[ic_cdk::inspect_message]
fn inspect_message() {
    ingress::inspect_message(&Ingress);
}

/// This canister's side of the filter: both sides' rules, each side's
/// answers for its own tenants' calls, this canister's operators, and a
/// push read as `push_at_ingress` reads it.
struct Ingress;

impl ingress::Filter for Ingress {
    fn rule(&self, method: &str) -> Option<ingress::Rule> {
        ingress_rule(method)
    }
    fn is_operator(&self, who: &candid::Principal) -> bool {
        is_operator(who)
    }
    fn signed_in(&self, method: &str, who: &candid::Principal, arg: &[u8]) -> Result<(), String> {
        if ic_git_authority::ingress::rule(method).is_some() {
            ic_git_authority::ingress::signed_in(method, who, arg)
        } else {
            ic_git_git::ingress::signed_in(method, who, arg)
        }
    }
    // Only the authority lists a member's call.
    fn member(&self, method: &str, who: &candid::Principal, repo: &str) -> Result<(), String> {
        ic_git_authority::ingress::member(method, who, repo)
    }
    fn inspect(&self, _method: &str, _who: &candid::Principal, arg: &[u8]) -> Result<(), String> {
        push_at_ingress(arg)
    }
}

/// Both sides' methods are this canister's: the authority's rule where
/// both name one (`create_repo`, `set_site`: here they are the tenant's
/// calls, and nothing is another canister's message), the git side's for
/// the rest.
fn ingress_rule(method: &str) -> Option<ingress::Rule> {
    ic_git_authority::ingress::rule(method).or_else(|| ic_git_git::ingress::rule(method))
}

/// A push as the filter reads it, its pack unread: taken when
/// `http_request_update` would get as far as the token, since without one
/// it answers 404 or 401 and changes nothing, when the git side is not
/// frozen, since it refuses one then uncharged, and when its payer's
/// cover pays for its bytes (mirror::payable), since a push nobody pays
/// for would cost this canister the message and the pack's read. A token
/// that stopped authorizing since the advertisement, or a push larger
/// than the cover, is refused here, and the gateway answers with an
/// error page of its own in place of the canister's answer.
fn push_at_ingress(arg: &[u8]) -> Result<(), String> {
    let (req, body_len) = ingress::http_request_less_body(arg)?;
    // Routed as `http_request_update` routes it, by its Host too: a push at
    // a site's domain is refused there before anything is charged, so it
    // is not taken in here (until 2026-11 it was, and its token's holder
    // could send 2 MiB of it for nothing, as often as they liked). Only a
    // Host that could be a domain walks the site configs (site::
    // repo_for_host), and a filter that runs out of instructions refuses
    // the message, which is this answer anyway.
    match route(&req) {
        Route::Rpc {
            service: Service::ReceivePack,
            repo,
        } if push_authorized(&repo, &req.headers).is_some() => transfer::check_unfrozen()
            .and_then(|()| mirror::payable(&repo, body_len))
            .map_err(|e| format!("http_request_update: {e}")),
        Route::Rpc {
            service: Service::ReceivePack,
            ..
        } => Err("http_request_update: push token required".to_string()),
        _ => Err("http_request_update: only a push comes here".to_string()),
    }
}

#[ic_cdk::update(guard = "is_admin")]
fn authorize(principal: candid::Principal) -> Result<(), String> {
    if principal == candid::Principal::anonymous() {
        return Err("refusing to authorize the anonymous principal".to_string());
    }
    auth::add_principal(principal)?;
    // Their repos pay nothing from now on (tenancy::operator_changed).
    tenancy::operator_changed(&principal);
    Ok(())
}

/// Refuses to empty the list: an allowlist with no members would leave the
/// admin API reachable only by controllers, which is a state nobody chose.
#[ic_cdk::update(guard = "is_admin")]
fn deauthorize(principal: candid::Principal) -> Result<(), String> {
    let current = auth::list_principals()?;
    if !current.contains(&principal) {
        return Err(format!("{principal} is not authorized"));
    }
    if current.len() == 1 {
        return Err("refusing to remove the last authorized principal".to_string());
    }
    auth::remove_principal(principal)?;
    tenancy::operator_changed(&principal);
    Ok(())
}

/// Public, like the controller list is: who may operate this canister is part
/// of what a verifier should be able to see.
#[ic_cdk::query]
fn list_authorized() -> Vec<candid::Principal> {
    auth::list_principals().unwrap_or_default()
}

/// Mint a push token for a repo, valid for `days` (default 30, at most
/// 365; see tokens.rs). Returned once, in the clear; only its sha256 is
/// stored. Use as the password in the remote URL:
/// https://ic:<token>@<canister>.raw.icp0.io/<repo>.git
/// `days` is a trailing opt, so a caller passing only the repo still works.
#[ic_cdk::update]
async fn create_push_token(repo: String, days: Option<u32>, key: Option<String>) -> Result<String, String> {
    mirror::may_write(&repo, &caller(), operator())?;
    transfer::check_unfrozen()?;
    // Refuse a bad lifetime, a key that cannot be bound, or a repo at its
    // token cap, before paying for randomness; mint checks the cap again
    // after the await.
    tokens::lifetime(days)?;
    tokens::bindable_key(key.as_deref())?;
    tokens::check_room(&repo)?;
    let bytes: Vec<u8> = ic_dev_kit_rs::intercanister::call_no_args(
        candid::Principal::management_canister(),
        "raw_rand",
    )
    .await?;
    // Membership may have changed while raw_rand was in flight.
    mirror::may_write(&repo, &caller(), operator())?;
    let token = hex::encode(&bytes[..16]);
    tokens::mint(&repo, &token, caller(), days, key.as_deref())?;
    Ok(token)
}

/// Require every push to the repo to be signed: a push with a token that
/// is not bound to an SSH key is refused (signed_push.rs). Owner or
/// operator.
#[ic_cdk::update]
async fn set_require_signed_push(repo: String, on: bool) -> Result<(), String> {
    tenancy::set_require_signed_push(&repo, &caller(), operator(), on).await
}

/// Create the secret seed push-certificate nonces are keyed with, once. From
/// init and post_upgrade on a timer, since raw_rand is a call; until it
/// lands the advertisement offers no push-cert, and a bound token's push is
/// refused as unsigned. A failed raw_rand is retried a minute later rather
/// than leaving bound tokens unusable until the next upgrade.
fn arm_push_cert_seed() {
    arm_push_cert_seed_after(std::time::Duration::ZERO);
}

fn arm_push_cert_seed_after(delay: std::time::Duration) {
    if signed_push::has_seed() {
        return;
    }
    ic_cdk_timers::set_timer(delay, async {
        let bytes: Result<Vec<u8>, String> = ic_dev_kit_rs::intercanister::call_no_args(
            candid::Principal::management_canister(),
            "raw_rand",
        )
        .await;
        match bytes {
            Ok(b) => signed_push::set_seed_once(&b),
            Err(_) => arm_push_cert_seed_after(std::time::Duration::from_secs(60)),
        }
    });
}

/// The live push tokens of a repo, by id, soonest to expire first. Public:
/// an id is a prefix of the token's hash, not the token, and says nothing a
/// holder could push with.
#[ic_cdk::query]
fn list_push_tokens(repo: String) -> Vec<tokens::PushTokenInfo> {
    tokens::list(&repo)
}

/// Revoke a token you could have minted: writers of its repo, or operators.
#[ic_cdk::update]
fn revoke_push_token(token: String) -> bool {
    match tokens::repo_of(&token) {
        Some(repo) if mirror::may_write(&repo, &caller(), operator()).is_ok() => tokens::revoke(&token),
        _ => false,
    }
}

/// Ids of dead push-token records (operators): ones that can never
/// authorize again and that no listing shows or revoke can remove -- a
/// record that does not decode, or an old-format bare repo name. Only a
/// bug or a rollback leaves one; see tokens.rs.
#[ic_cdk::query(guard = "is_admin")]
fn dead_push_tokens() -> Vec<String> {
    tokens::dead_ids()
}

/// Remove a dead push-token record by id (operators). A live one is
/// refused: revoke_push_token_id removes those.
#[ic_cdk::update(guard = "is_admin")]
fn purge_dead_push_token(id: String) -> Result<(), String> {
    tokens::purge_dead(&id)
}

/// Revoke a token by the id `list_push_tokens` shows, without holding the
/// token. Same permission as `revoke_push_token`.
#[ic_cdk::update]
fn revoke_push_token_id(id: String) -> Result<(), String> {
    let (key, repo) = tokens::find_id(&id)?;
    mirror::may_write(&repo, &caller(), operator())?;
    tokens::revoke_key(&key);
    Ok(())
}

/// Open a pull request: ask that the branch `head` be merged into the
/// branch `base` of the same repo (pulls.rs; docs/TENANCY.md, "Pull
/// requests"). Writers of the repo, or operators. Nothing is merged here:
/// a writer merges and pushes, and that push marks the request merged.
/// Returns the request's id in the repo.
#[ic_cdk::update]
fn open_pull(repo: String, head: String, base: String, title: String, description: String) -> Result<u64, String> {
    mirror::may_write(&repo, &caller(), operator())?;
    transfer::check_unfrozen()?;
    pulls::open(&repo, caller(), &head, &base, &title, &description, clock::now_ns())
}

/// Close an open pull request without merging it: a writer of the repo,
/// an operator, or the request's author.
#[ic_cdk::update]
fn close_pull(repo: String, id: u64) -> Result<(), String> {
    if !pulls::is_author_of_open(&repo, id, &caller()) {
        mirror::may_write(&repo, &caller(), operator())?;
    }
    transfer::check_unfrozen()?;
    pulls::close(&repo, id, caller(), clock::now_ns())
}

/// A repo's pull requests, newest first from position `from`: the open
/// ones, or (`open` false) the merged and closed ones it still keeps. At
/// most `max`, and at most 50, a call.
#[ic_cdk::query]
fn list_pulls(repo: String, open: bool, from: u64, max: u32) -> pulls::PullPage {
    pulls::list(&repo, open, from, max)
}

/// One pull request, with where its branches are now.
#[ic_cdk::query]
fn get_pull(repo: String, id: u64) -> Option<pulls::PullView> {
    pulls::get(&repo, id)
}

#[ic_cdk::query]
fn list_refs(repo: String) -> Vec<(String, String)> {
    store::list_refs(&repo)
        .into_iter()
        .map(|(name, oid)| (name, store::oid_hex(&oid)))
        .collect()
}

#[ic_cdk::query]
fn list_repos() -> Vec<String> {
    store::list_repos()
}

// --- tenancy: accounts, ownership, membership, votes (docs/TENANCY.md) --------

/// Fund the caller's account with the cycles attached to this call.
#[ic_cdk::update]
fn deposit() -> Result<tenancy::Account, String> {
    let who = caller();
    if who == candid::Principal::anonymous() {
        return Err("sign in first: the anonymous principal cannot hold a balance".into());
    }
    let available = ic_cdk::api::msg_cycles_available();
    tenancy::check_deposit(available)?;
    let accepted = ic_cdk::api::msg_cycles_accept(available);
    Ok(tenancy::credit(&who, accepted.min(u64::MAX as u128) as u64))
}

/// Fund `beneficiary`'s account with the cycles attached to this call. For
/// deposits that arrive through a proxy -- a cycles wallet canister, another
/// canister paying on a user's behalf -- where the caller is not the tenant.
#[ic_cdk::update]
fn deposit_for(beneficiary: candid::Principal) -> Result<tenancy::Account, String> {
    if beneficiary == candid::Principal::anonymous() {
        return Err("the anonymous principal cannot hold a balance".into());
    }
    let available = ic_cdk::api::msg_cycles_available();
    tenancy::check_deposit(available)?;
    let accepted = ic_cdk::api::msg_cycles_accept(available);
    Ok(tenancy::credit(&beneficiary, accepted.min(u64::MAX as u128) as u64))
}

/// Fund the caller's account from cycles they approved to this canister on
/// the cycles ledger (icrc2_approve). Returns the new balance.
#[ic_cdk::update]
async fn deposit_from_cycles_ledger(amount: u64) -> Result<u64, String> {
    ledger::deposit_from_cycles_ledger(caller(), amount).await
}

/// Finish pending cycles deposit `id` (see pending_cycles_deposits) whose
/// outcome was unknown: its replay is one the ledger takes only once. For
/// the depositor or an operator; returns the depositor's balance.
#[ic_cdk::update]
async fn finish_cycles_deposit(id: u64) -> Result<u64, String> {
    ledger::finish(caller(), operator(), id).await
}

/// Settle failed cycles deposit `id` (see failed_cycles_deposits) once the
/// cycles ledger shows whether it happened, by the transfer whose
/// `created_at_time` is `id`: one that did is credited. Operators only.
/// Returns the depositor's balance.
#[ic_cdk::update(guard = "is_admin")]
async fn cycles_resolve_failed(id: u64, happened: bool) -> Result<u64, String> {
    ledger::resolve_failed(id, happened).await
}

/// Cycles deposits not yet settled.
#[ic_cdk::query]
fn pending_cycles_deposits() -> Vec<ledger::PendingCyclesDeposit> {
    ledger::pending()
}

/// Cycles deposits no replay can settle, for the operators to resolve
/// (cycles_resolve_failed).
#[ic_cdk::query]
fn failed_cycles_deposits() -> Vec<ledger::FailedCyclesDeposit> {
    ledger::failed()
}

/// Fund your balance with ICP: approve this canister on the ICP ledger for
/// `e8s` plus one fee, then call this. The ICP goes to the cycles minting
/// canister, which turns it into cycles for this canister; you are credited
/// exactly those cycles. Returns your new balance. See icp.rs.
#[ic_cdk::update]
async fn deposit_from_icp(e8s: u64) -> Result<u64, String> {
    icp::deposit_from_icp(caller(), e8s).await
}

/// Finish pending ICP deposit `id` (see pending_icp_deposits): replay its
/// transfer if the outcome was unknown, then have the cycles minting
/// canister convert it and credit the cycles. For the depositor or an
/// operator; credits the depositor and returns their new balance.
#[ic_cdk::update]
async fn finish_icp_deposit(id: u64) -> Result<u64, String> {
    icp::finish_icp_deposit(caller(), operator(), id).await
}

/// Your gas balance (docs/EVM_GAS.md): approve this canister on the gas
/// ledger (`get_gas_ledger`) for `amount` plus one fee, then call this.
/// The amount is pulled into ic-git's account and credited whole, in the
/// ledger's base units (wei, on the ck ledgers). Returns what is available.
#[ic_cdk::update]
async fn deposit_gas(amount: candid::Nat) -> Result<candid::Nat, String> {
    let amount = u128::try_from(amount.0).map_err(|_| "the amount is more than any balance holds".to_string())?;
    gas::deposit(caller(), amount).await.map(candid::Nat::from)
}

/// Send `amount` of your gas balance, less one ledger fee, to your own
/// account on the gas ledger. Returns what is left available.
#[ic_cdk::update]
async fn withdraw_gas(amount: candid::Nat) -> Result<candid::Nat, String> {
    let amount = u128::try_from(amount.0).map_err(|_| "the amount is more than any balance holds".to_string())?;
    gas::withdraw(caller(), amount).await.map(candid::Nat::from)
}

/// Finish pending gas transfer `id` (see pending_gas_transfers) whose
/// outcome was unknown: its replay is one the ledger takes only once. For
/// the one it is for, or an operator.
#[ic_cdk::update]
async fn finish_gas_transfer(id: u64) -> Result<candid::Nat, String> {
    gas::finish(caller(), operator(), id).await.map(candid::Nat::from)
}

/// The ledger gas balances are held on.
#[ic_cdk::query]
fn get_gas_ledger() -> Result<candid::Principal, String> {
    gas::ledger()
}

/// `principal`'s gas balance on the ledger in force.
#[ic_cdk::query]
fn get_gas_account(principal: candid::Principal) -> Result<gas::GasAccount, String> {
    gas::account(&principal)
}

/// `principal`'s most recent settled gas charges on the ledger in force,
/// newest last: what each transaction cost on the chain, and the markup.
#[ic_cdk::query]
fn get_gas_charges(principal: candid::Principal) -> Result<Vec<gas::GasCharge>, String> {
    gas::charges(&principal)
}

/// What EVM transactions hold of their payers' gas balances until their
/// receipts settle them.
#[ic_cdk::query]
fn gas_holds() -> Vec<gas::GasHold> {
    gas::holds()
}

/// What every payer's settled transactions on the ledger in force came
/// to: what the EOA spent for them, and what the markup collected.
#[ic_cdk::query]
fn get_gas_totals() -> Result<gas::GasTotals, String> {
    gas::ledger().map(|l| gas::totals(&l))
}

/// Give back hold `id` whole, for a transaction that never landed (dropped
/// from every mempool). Operators only: a transaction that is merely slow
/// would then be paid for by the EOA's float alone.
#[ic_cdk::update(guard = "is_admin")]
fn gas_release_hold(id: u64) -> Result<gas::GasHold, String> {
    gas::release_hold(id)
}

/// Settle hold `id` at what its transaction cost on the chain, for one
/// that landed but whose receipt cannot be read (its logs are more than a
/// provider's reply may hold): `gas_used` and `effective_gas_price` as the
/// chain shows them. Charged as its receipt would have charged it, never
/// more than the hold, and the rest given back. Operators only.
#[ic_cdk::update(guard = "is_admin")]
fn gas_settle_hold(id: u64, gas_used: u128, effective_gas_price: u128) -> Result<gas::GasCharge, String> {
    gas::settle_hold(id, gas_used, effective_gas_price)
}

/// Settle failed gas transfer `id` (see failed_gas_transfers) once its
/// ledger shows whether it happened, by the transfer whose
/// `created_at_time` is `id`: a deposit that did is credited, a withdrawal
/// that did not is given back. Operators only. Returns the account it is
/// for.
#[ic_cdk::update(guard = "is_admin")]
fn gas_resolve_failed(id: u64, happened: bool) -> Result<gas::GasAccount, String> {
    gas::resolve_failed(id, happened)
}

/// ic-git's float on the chain (docs/EVM_GAS.md, section 5): the EOA's
/// balance as last read, against the target, floor and margin in wei.
#[ic_cdk::query]
fn get_gas_float() -> Result<evm::GasFloat, String> {
    evm::gas_float()
}

/// Read the EOA's balance now. Operators only: it pays for outcalls.
#[ic_cdk::update(guard = "is_admin")]
async fn gas_float_refresh() -> Result<evm::GasFloat, String> {
    evm::gas_float_refresh().await
}

/// The refill of ic-git's EOA through the ckETH minter: the last tick's
/// report and the refills the minter has made (docs/EVM_GAS.md, section 5).
#[ic_cdk::query]
fn get_gas_refills() -> Result<refill::RefillStatus, String> {
    refill::status()
}

/// Run the refill tick now rather than at the hour. Operators only: it
/// pays for outcalls and moves ckETH.
#[ic_cdk::update(guard = "is_admin")]
async fn gas_refill_now() -> Result<refill::RefillReport, String> {
    refill::tick().await
}

/// Credit the markup's surplus back to the balances it came from, in
/// proportion to the markup each paid. Operators only. Returns what was
/// credited, in the ledger's smallest unit.
#[ic_cdk::update(guard = "is_admin")]
fn gas_credit_surplus() -> Result<candid::Nat, String> {
    gas::credit_surplus().map(candid::Nat::from)
}

/// Gas transfers not yet settled.
#[ic_cdk::query]
fn pending_gas_transfers() -> Vec<gas::PendingGasTransfer> {
    gas::pending()
}

/// Gas transfers no replay can settle, for the operators to resolve
/// (gas_resolve_failed).
#[ic_cdk::query]
fn failed_gas_transfers() -> Vec<gas::FailedGasTransfer> {
    gas::failed()
}

/// ICP deposits not yet credited or settled.
#[ic_cdk::query]
fn pending_icp_deposits() -> Vec<icp::PendingIcpDeposit> {
    icp::pending()
}

/// ICP deposits no retry can finish, for the operator to resolve by hand.
#[ic_cdk::query]
fn failed_icp_deposits() -> Vec<icp::FailedIcpDeposit> {
    icp::failed()
}

#[ic_cdk::query]
fn get_account(principal: candid::Principal) -> tenancy::Account {
    tenancy::get_account(&principal)
}

/// Repos a principal owns or is a member of.
#[ic_cdk::query]
fn my_repos(principal: candid::Principal) -> Vec<String> {
    tenancy::repos_of(&principal)
}

#[ic_cdk::query]
fn get_repo_info(repo: String) -> Option<tenancy::RepoInfo> {
    tenancy::repo_info(&repo)
}

// Whatever changes which commits of a repo are approved -- its voters, its
// owner, its threshold, a ballot -- reaches the git side as a write of the
// approved-set mirror, and the git side follows it (jobs::follow_approvals):
// the site moves to the newest approved commit and its deploy is queued
// (phase 3, step 9). Nothing here has to ask.

/// Grant a principal a role on a repo: "writer" (push, tokens, config) or
/// "voter" (approve commits for deploy). Owner or operator only.
#[ic_cdk::update]
async fn add_member(repo: String, principal: candid::Principal, role: String) -> Result<Vec<tenancy::Member>, String> {
    // A voter added back brings their earlier ballots back into the count.
    // Re-adding a writer as a voter is a demotion, which revokes their push
    // tokens (mirror::set_push_policy).
    tenancy::add_member(&repo, &caller(), operator(), principal, tenancy::Role::parse(&role)?).await
}

#[ic_cdk::update]
async fn remove_member(repo: String, principal: candid::Principal) -> Result<Vec<tenancy::Member>, String> {
    tenancy::remove_member(&repo, &caller(), operator(), principal).await
}

/// Offer a repo to a new owner, who owns and pays for it once they take
/// it (`accept_transfer`); until then nothing changes. A caller naming
/// themself takes it at once.
#[ic_cdk::update]
async fn transfer_repo(repo: String, new_owner: candid::Principal) -> Result<(), String> {
    tenancy::transfer_repo(&repo, &caller(), operator(), new_owner).await?;
    // Taken at once (a caller naming themself): the app canister follows.
    apps::settle_app_controllers(&repo).await
}

/// Take a repo offered to the caller.
#[ic_cdk::update]
async fn accept_transfer(repo: String) -> Result<(), String> {
    // The owner is an approver, so a new owner changes whose ballots count.
    // The previous owner's push tokens go with the repo, unless they can
    // still write as an operator (mirror::set_push_policy). The app
    // canister's controllers follow: the new owner's, not the old one's.
    tenancy::accept_transfer(&repo, &caller()).await?;
    apps::settle_app_controllers(&repo).await
}

/// Withdraw a repo's offer: the one it was made to, or its owner.
#[ic_cdk::update]
async fn cancel_transfer(repo: String) -> Result<(), String> {
    tenancy::cancel_transfer(&repo, &caller(), operator()).await
}

/// Approvals a commit needs from voters before the deploy queue runs it, and
/// before a site serves it (see `site::served_commit`): raising it from 0 on
/// a live site takes the site down until a commit is approved.
#[ic_cdk::update]
async fn set_required_votes(repo: String, k: u32) -> Result<(), String> {
    tenancy::set_required_votes(&repo, &caller(), operator(), k).await
}

/// What a ballot did to its commit's count.
#[derive(candid::CandidType)]
struct BallotTally {
    approvals: u32,
    objections: u32,
    required: u32,
    reached: bool,
}

/// Cast (or change) a ballot on a commit: approve, reject (a "no", or an
/// approval withdrawn) or object with a reason. An objection counts -1: the
/// commit passes when approvals minus objections reach the threshold.
/// When the ballot changes which commit is the newest approved one -- tip
/// or not, approving, withdrawing or objecting -- the site moves to it and
/// its deploy is queued. Any ballot also retries the approved commit's
/// deploy if the app is not running it (an earlier attempt failed), so
/// voters can get the app back in step with the site without first taking
/// the site down.
#[ic_cdk::update]
async fn cast_ballot(
    repo: String,
    commit: String,
    decision: tenancy::Vote,
    reason: Option<String>,
) -> Result<BallotTally, String> {
    let cast = tenancy::cast_ballot(&repo, &caller(), &commit, decision, reason.clone()).await?;
    let t = cast.tally;
    feed::ballot(&repo, &caller(), &commit, decision, reason.as_deref(), &t, cast.was_reached);
    Ok(BallotTally {
        approvals: t.approvals,
        objections: t.objections,
        required: t.required,
        reached: t.reached,
    })
}

/// The two-way form of `cast_ballot`, kept for clients that predate
/// objections. Returns (approvals, required).
#[ic_cdk::update]
async fn vote(repo: String, commit: String, approve: bool) -> Result<(u32, u32), String> {
    let cast = tenancy::vote(&repo, &caller(), &commit, approve).await?;
    let t = cast.tally;
    let decision = if approve { tenancy::Vote::Approve } else { tenancy::Vote::Reject };
    feed::ballot(&repo, &caller(), &commit, decision, None, &t, cast.was_reached);
    Ok((t.approvals, t.required))
}

/// All of /api: the path parsed once, the authority's routes first, then
/// the git side's.
fn api_route(url: &str) -> HttpResponse {
    let path = ic_dev_kit_rs::http::extract_path(url);
    match httpjson::ApiPath::parse(path) {
        Some(req) => api_authority::handle(&req).unwrap_or_else(|| api::handle(&req, url)),
        None => httpjson::error(404, "not found"),
    }
}

#[ic_cdk::query]
fn get_votes(repo: String, commit: String) -> Vec<tenancy::Ballot> {
    tenancy::votes(&repo, &commit)
}

#[ic_cdk::query]
fn get_pricing() -> tenancy::Pricing {
    tenancy::pricing()
}

#[ic_cdk::update(guard = "is_admin")]
fn set_pricing(p: tenancy::Pricing) -> Result<(), String> {
    tenancy::check_pricing(&p)?;
    tenancy::set_pricing(p);
    // What every payer covers is priced in it (mirrors::mark_cover).
    mirrors::mark_all_covers();
    Ok(())
}

/// Operator only: settle rent now instead of waiting for the hourly timer,
/// and top the site hosts up as it would. Returns (repos charged, cycles
/// collected).
#[ic_cdk::update(guard = "is_admin")]
async fn charge_rent_now() -> (u32, u64) {
    let rent = tenancy::charge_rent_all();
    let _ = ic_git_authority::funding::top_up_site_hosts().await;
    rent
}

#[ic_cdk::update(guard = "is_admin")]
fn set_cycles_ledger(principal: candid::Principal) -> Result<(), String> {
    ledger::set_ledger_id(principal);
    Ok(())
}

/// Hold gas balances on `ledger`, or with none on the ck ledger of the
/// configured EVM chain (ckETH, ckSepoliaETH). Balances are kept per
/// ledger, so a change leaves what is held on the old one where it is.
#[ic_cdk::update(guard = "is_admin")]
fn set_gas_ledger(ledger: Option<candid::Principal>) -> Result<(), String> {
    gas::set_ledger(ledger);
    Ok(())
}

/// Point ICP deposits at another ICP ledger and cycles minting canister
/// (local testing; mainnet ids are the defaults).
#[ic_cdk::update(guard = "is_admin")]
fn set_icp_ledgers(ledger: candid::Principal, cmc: candid::Principal) -> Result<(), String> {
    icp::set_ids(ledger, cmc);
    Ok(())
}

/// Create the repo's app canister from the owner's balance, with the owner
/// and this canister as controllers. Then `set_wasm_deploy(repo, "app", ...)`.
#[ic_cdk::update]
async fn create_app_canister(repo: String, cycles: u64) -> Result<candid::Principal, String> {
    apps::create_app_canister(&repo, &caller(), operator(), cycles).await
}

/// Move cycles from the owner's balance into the repo's app canister.
#[ic_cdk::update]
async fn top_up_app_canister(repo: String, cycles: u64) -> Result<(), String> {
    apps::top_up_app_canister(&repo, &caller(), operator(), cycles).await
}

/// Govern the repo's app canister (docs/GOVERNANCE.md): this canister
/// becomes its only controller and the owner is removed, so its code
/// changes only by an approved commit's deploy; the repo's required votes,
/// voters, owner and deploy config become votes too (propose_policy_change),
/// and required votes can no longer be 0. One-way. Owner only, with votes
/// required and an app canister. Returns the governed canister.
#[ic_cdk::update]
async fn govern_app_canister(repo: String) -> Result<candid::Principal, String> {
    apps::govern_app_canister(&repo, &caller()).await
}

/// Cast a ballot on a change to the repo's policy or deploy config, under
/// the same rule as a commit: approve, reject or object with a reason, and
/// the change applies the moment approvals minus objections reach the
/// required votes. Any voter may. On a governed repo this is the only way
/// to make such a change; on another, the owner could also make it directly.
/// A Transfer to a new owner also takes the owner's own approval, and is
/// reported as not reached until it has it.
#[ic_cdk::update]
async fn propose_policy_change(
    repo: String,
    change: tenancy::PolicyChange,
    decision: tenancy::Vote,
    reason: Option<String>,
) -> Result<BallotTally, String> {
    let described = change.describe();
    let (t, apply) = tenancy::propose_policy_change(&repo, &caller(), change, decision, reason.clone()).await?;
    feed::policy_ballot(&repo, &caller(), &described, decision, reason.as_deref(), &t);
    // The deploy configs live in configs.rs; tenancy decided, this applies.
    // A changed threshold or voter set reaches the git side as the
    // approved-set mirror's write, which it follows; a writer re-added as a
    // voter, or a transferred-away owner, loses their push tokens as the
    // change is saved (mirror::set_push_policy).
    match apply {
        Some(tenancy::PolicyChange::WasmDeploy { target, source_path }) => configs::set_wasm(&repo, target, source_path).await?,
        Some(tenancy::PolicyChange::DeployMode { mode }) => configs::set_mode(&repo, deploy::DeployMode::parse(&mode)?).await?,
        Some(tenancy::PolicyChange::EvmDeploy { source_path, gas_limit }) => configs::set_evm(&repo, source_path, gas_limit).await?,
        // The site config is the git side's: the change stays pending
        // until it has taken it.
        Some(c @ tenancy::PolicyChange::SiteRoot { .. }) => tenancy::apply_site_root(&repo, &c).await?,
        _ => {}
    }
    Ok(BallotTally {
        approvals: t.approvals,
        objections: t.objections,
        required: t.required,
        reached: t.reached,
    })
}

/// Policy changes proposed on the repo and not yet applied, with their
/// ballots and count.
#[ic_cdk::query]
fn get_policy_proposals(repo: String) -> Vec<tenancy::Proposal> {
    tenancy::proposals(&repo)
}

/// Deposits whose cycles reached this canister's ledger account but could
/// not be withdrawn into it; the tenant was credited, the operator sweeps.
#[ic_cdk::query]
fn stranded_deposits() -> Vec<ledger::Stranded> {
    ledger::stranded()
}

// --- on-chain build spike (Track B rung R0; see ROADMAP.md) -----------------
//
// The compile, link, measure and job calls from here to the deploy
// section, and the interpreter below (run_wasm, run_wat), are the build
// spike's bench: they compile, link, meter and run whatever the caller
// sends, on this canister's cycles, with no one charged. Operators only. Open, each was a full message of
// instructions, or heap that nothing frees (the compile jobs), for any
// caller, the anonymous one included. The deploy path does not come
// through these: it calls the compiler itself, for a repo that is charged.
// A worker's compile_module is called by its coordinator, which the
// worker's operators authorize.

/// Compile WebAssembly text (WAT) to a wasm binary, in-canister. The smallest
/// real compiler that proves the source -> artifact pipeline on-chain.
#[ic_cdk::query(guard = "is_admin")]
fn compile_wat(text: String) -> Result<Vec<u8>, String> {
    compile::compile_wat(&text)
}

/// Same compile, but returns size + sha256 instead of the bytes -- convenient
/// to inspect over `dfx canister call`.
#[ic_cdk::query(guard = "is_admin")]
fn compile_wat_info(text: String) -> Result<compile::CompileInfo, String> {
    compile::compile_wat_info(&text)
}

// --- on-chain build: R1 minimal language (see ROADMAP.md) -------------------

/// Compile R1 language source to a wasm binary, in-canister. Unlike compile_wat
/// (an assembler), this is a real compiler: lexer + parser + wasm codegen.
#[ic_cdk::query(guard = "is_admin")]
fn compile_lang(text: String) -> Result<Vec<u8>, String> {
    lang::compile_checked(&text)
}

/// Compile R1 source, returning size + sha256 instead of the bytes.
#[ic_cdk::query(guard = "is_admin")]
fn compile_lang_info(text: String) -> Result<compile::CompileInfo, String> {
    let wasm = lang::compile_checked(&text)?;
    Ok(compile::info_of(&wasm))
}

// --- R2: instruction metering, ceiling measurement, resumable compile -------

/// Run `f` and report the wasm instructions it consumed alongside its result.
fn metered<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let start = ic_cdk::api::instruction_counter();
    let result = f();
    (result, ic_cdk::api::instruction_counter() - start)
}

#[derive(candid::CandidType)]
struct MeteredCompile {
    wasm_len: u64,
    sha256_hex: String,
    instructions: u64,
}

#[derive(candid::CandidType)]
struct MeasureResult {
    funcs: u32,
    wasm_len: u64,
    instructions: u64,
}

#[derive(candid::CandidType)]
struct JobProgress {
    done: bool,
    done_funcs: u32,
    total_funcs: u32,
    instructions: u64,
}

/// Compile R1 source and report how many wasm instructions the compile itself
/// cost. An update call so the measurement gets the full ~40B budget.
#[ic_cdk::update(guard = "is_admin")]
fn compile_lang_metered(text: String) -> Result<MeteredCompile, String> {
    let (wasm, instructions) = metered(|| lang::compile_checked(&text));
    let info = compile::info_of(&wasm?);
    Ok(MeteredCompile {
        wasm_len: info.wasm_len,
        sha256_hex: info.sha256_hex,
        instructions,
    })
}

/// Compile a generated `funcs`-function program in one call and report the
/// instruction cost -- used to chart the single-message compile ceiling.
#[ic_cdk::update(guard = "is_admin")]
fn measure_compile(funcs: u32) -> Result<MeasureResult, String> {
    if funcs == 0 {
        return Err("funcs must be >= 1".into());
    }
    let src = lang::synthetic_program(funcs);
    let (wasm, instructions) = metered(|| lang::compile_checked(&src));
    Ok(MeasureResult {
        funcs,
        wasm_len: wasm?.len() as u64,
        instructions,
    })
}

/// Start a resumable compile; returns a job id. Codegen happens in later steps.
#[ic_cdk::update(guard = "is_admin")]
fn compile_job_start(text: String) -> Result<u64, String> {
    lang::job::start(&text)
}

/// Codegen up to `batch` more functions of a job, reporting progress + cost.
#[ic_cdk::update(guard = "is_admin")]
fn compile_job_step(id: u64, batch: u32) -> Result<JobProgress, String> {
    let (progress, instructions) = metered(|| lang::job::step(id, batch as usize));
    let (done, done_funcs, total_funcs) = progress?;
    Ok(JobProgress {
        done,
        done_funcs: done_funcs as u32,
        total_funcs: total_funcs as u32,
        instructions,
    })
}

/// Finish a fully-stepped job: assemble, validate, and return the wasm bytes.
#[ic_cdk::update(guard = "is_admin")]
fn compile_job_take(id: u64) -> Result<Vec<u8>, String> {
    lang::job::take(id)
}

// --- R3: separate compilation across modules --------------------------------

/// Compile one module in isolation to a portable object (serde-encoded). The
/// object records the module's exports and the imports it expects, with call
/// sites left as unresolved relocations. This is the unit R4 will distribute:
/// one module per canister.
#[ic_cdk::query(guard = "is_admin")]
fn compile_module(source: String) -> Result<Vec<u8>, String> {
    let obj = lang::link::compile_module(&source)?;
    serde_json::to_vec(&obj).map_err(|e| e.to_string())
}

/// Link separately-compiled module objects (as returned by compile_module) into
/// one validated wasm binary, resolving cross-module calls.
#[ic_cdk::query(guard = "is_admin")]
fn link_module_objects(objects: Vec<Vec<u8>>) -> Result<Vec<u8>, String> {
    let objs: Result<Vec<_>, String> = objects
        .iter()
        .map(|b| serde_json::from_slice(b).map_err(|e| e.to_string()))
        .collect();
    lang::link::link(&objs?)
}

/// Convenience: separately compile each source, then link -- the whole R3
/// pipeline in one call. Returns size + sha256 of the linked wasm.
#[ic_cdk::query(guard = "is_admin")]
fn compile_and_link_info(sources: Vec<String>) -> Result<compile::CompileInfo, String> {
    let objs: Result<Vec<_>, String> = sources
        .iter()
        .map(|s| lang::link::compile_module(s))
        .collect();
    let wasm = lang::link::link(&objs?)?;
    Ok(compile::info_of(&wasm))
}

// --- R4: distribute compilation across a worker fleet -----------------------

#[derive(candid::CandidType)]
struct DistributeReport {
    wasm_len: u64,
    sha256_hex: String,
    module_count: u32,
    worker_count: u32,
}

/// Register the compiler worker pool (canisters exposing `compile_module`).
#[ic_cdk::update(guard = "is_admin")]
fn set_compiler_workers(workers: Vec<candid::Principal>) -> Result<(), String> {
    fleet::set_workers(&workers);
    Ok(())
}

#[ic_cdk::query]
fn get_compiler_workers() -> Vec<candid::Principal> {
    fleet::get_workers()
}

/// Distribute each module's compile across the worker fleet (concurrently),
/// then link the results into one wasm binary.
#[ic_cdk::update(guard = "is_admin")]
async fn compile_distributed(sources: Vec<String>) -> Result<Vec<u8>, String> {
    fleet::compile_distributed(&fleet::get_workers(), sources).await
}

/// Same as compile_distributed, reporting size/sha256 plus how many modules
/// were fanned out across how many workers.
#[ic_cdk::update(guard = "is_admin")]
async fn compile_distributed_info(sources: Vec<String>) -> Result<DistributeReport, String> {
    let module_count = sources.len() as u32;
    let workers = fleet::get_workers();
    let worker_count = workers.len() as u32;
    let wasm = fleet::compile_distributed(&workers, sources).await?;
    let info = compile::info_of(&wasm);
    Ok(DistributeReport {
        wasm_len: info.wasm_len,
        sha256_hex: info.sha256_hex,
        module_count,
        worker_count,
    })
}

// --- deploy-on-push (first slice of m4; see ARCHITECTURE.md / ROADMAP.md) ----

/// Configure compile-and-deploy for a repo: on push to the deploy branch, the
/// source at `source_path` (.wat or .lang, compiled here, or a committed
/// .wasm, validated) is installed into `target`. A governed repo deploys
/// .wasm only. The git canister must be a controller of `target`. Install mode
/// defaults to upgrade; change it with set_deploy_mode.
#[ic_cdk::update]
async fn set_wasm_deploy(repo: String, target: String, source_path: String) -> Result<(), String> {
    let m = tenancy::can_admin(&repo, &caller(), operator())?;
    // Governed: what the queue installs is the voters' decision.
    tenancy::locked(&m, "the deploy config", Some("WasmDeploy"))?;
    // "app" names the repo's own app canister (create_app_canister).
    let target = if target == "app" {
        m.app_canister
            .ok_or_else(|| format!("repo {repo} has no app canister; call create_app_canister"))?
            .to_text()
    } else {
        target
    };
    configs::set_wasm(&repo, target, source_path).await
}

/// Set a repo's install mode: "upgrade" (default; preserves target state) or
/// "reinstall" (wipes target state).
#[ic_cdk::update]
async fn set_deploy_mode(repo: String, mode: String) -> Result<(), String> {
    let m = tenancy::can_admin(&repo, &caller(), operator())?;
    tenancy::locked(&m, "the install mode", Some("DeployMode"))?;
    configs::set_mode(&repo, deploy::DeployMode::parse(&mode)?).await
}

/// Run the configured deploy now against the repo's release commit -- the
/// deploy-branch tip, or with votes required the approved commit the site
/// serves -- without waiting for a push. Returns the outcome. Redeploys even
/// when the commit is already in the EVM provenance log (the push path
/// dedupes).
#[ic_cdk::update]
async fn deploy_now(repo: String) -> Result<deploy::DeployStatus, String> {
    tenancy::can_admin(&repo, &caller(), operator())?;
    let (commit, job) = deploy::release_job(&repo).await?;
    // Asked again after the wait: the caller may have lost the repo.
    tenancy::can_admin(&repo, &caller(), operator())?;
    Ok(deploy::run_now(&repo, commit, job).await)
}

#[ic_cdk::query]
fn get_deploy_config(repo: String) -> Option<deploy::DeployConfig> {
    configs::get_wasm(&repo)
}

#[ic_cdk::query]
fn get_deploy_status(repo: String) -> Option<deploy::DeployStatus> {
    deploy::get_status(&repo)
}

/// Append-only provenance log for a repo: each deploy's binding of on-chain
/// commit to deployed wasm hash. Immutable record, independently re-verifiable
/// by reproducibly rebuilding the commit.
#[ic_cdk::query]
fn get_deploy_history(repo: String) -> Vec<deploy::DeployRecord> {
    deploy::get_history(&repo)
}

/// Number of deploy jobs waiting in the timer-driven queue.
#[ic_cdk::query]
fn deploy_queue_len() -> u64 {
    deploy::queue_len() as u64
}

/// E2: configure push-to-EVM for a repo. On push to the deploy branch, the
/// committed hex artifact at `source_path` (.hex, creation bytecode) is
/// deployed as a CREATE transaction on the chain in the global EVM config,
/// with the commit oid recorded in the provenance log. Coexists with
/// set_wasm_deploy: a repo can deploy to a canister and an EVM chain from the
/// same push.
#[ic_cdk::update]
async fn set_evm_deploy(repo: String, source_path: String, gas_limit: u64) -> Result<(), String> {
    let m = tenancy::can_admin(&repo, &caller(), operator())?;
    // Governed: what a push deploys is the voters' decision, on this
    // chain as in the app canister.
    tenancy::locked(&m, "the EVM deploy config", Some("EvmDeploy"))?;
    // One definition of "could this canister deploy at all", shared with the
    // deploy leg and with the evm_deploy endpoint, so a config accepted here
    // cannot be rejected at drain time for a reason this check missed.
    configs::set_evm(&repo, source_path, gas_limit).await
}

#[ic_cdk::query]
fn get_evm_deploy_config(repo: String) -> Option<deploy::EvmDeployConfig> {
    configs::get_evm(&repo)
}

#[ic_cdk::query]
fn get_evm_deploy_status(repo: String) -> Option<deploy::EvmDeployStatus> {
    deploy::get_evm_status(&repo)
}

// --- F0: verifiable frontend serving (see VISION.md section 2) ---------------

/// Turn on bundle serving for a repo: GET /site/<repo>/<path> serves blobs
/// from `root` (a directory in the repo tree; "" = repo root) at the served
/// commit (the deploy-branch tip, or with votes required the newest approved
/// commit), each response bound to its commit via X-Ic-Git-Commit. The
/// authority decides; the git side keeps the config (phase 3, step 12c).
/// On a governed repo the root is a vote (`SiteRoot`, propose_policy_change).
#[ic_cdk::update]
async fn set_site(repo: String, root: String) -> Result<(), String> {
    tenancy::set_site(&repo, &caller(), operator(), root).await
}

/// Name the site's own domains (docs/TENANCY.md, "Custom domains"): a
/// request whose Host is one of them is served the site from its root,
/// and /.well-known/ic-domains lists them for the boundary nodes. The
/// whole list each time; empty takes the site off every domain. Owner or
/// operator; the owner pays a push's base fee, a list of more than eight
/// is refused, and the git side checks the names and refuses one another
/// repo holds (`tenancy::set_site_domains`).
#[ic_cdk::update]
async fn set_site_domains(repo: String, domains: Vec<String>) -> Result<(), String> {
    tenancy::set_site_domains(&repo, &caller(), operator(), domains).await
}

/// Turn the repo's site host on or off (docs/LARGE_SITES.md, section 1):
/// a canister of the site alone, at an origin of its own, which the git
/// side creates, copies the site to at each change, and alone controls.
/// Owner or operator, on a governed repo too. On, the owner pays its
/// creation and its first cycles; off, what it holds comes back to the
/// owner's balance (`tenancy::set_site_host`). The answer names it, on.
#[ic_cdk::update]
async fn set_site_host(repo: String, on: bool) -> Result<Option<candid::Principal>, String> {
    tenancy::set_site_host(&repo, &caller(), operator(), on).await
}

/// What the authority's side has on record of the repo's site host: the
/// canister it tops up, what the owner has paid in for it and not had
/// back (the most a turn-off credits), and its top-ups.
#[ic_cdk::query]
fn get_site_host_record(repo: String) -> Option<ic_git_authority::site_hosts::HostRecord> {
    ic_git_authority::site_hosts::get(&repo)
}

/// A repo's site host, if it has one (docs/LARGE_SITES.md, section 1).
#[ic_cdk::query]
fn get_site_host(repo: String) -> Option<ic_git_git::site_hosts::SiteHost> {
    ic_git_git::site_hosts::get(&repo)
}

/// The SHA-256 of the site host module this canister installs.
#[ic_cdk::query]
fn site_host_module() -> Option<String> {
    ic_git_git::site_hosts::module_hash()
}

#[ic_cdk::query]
fn get_site(repo: String) -> Option<site::SiteConfig> {
    site::get_config(&repo)
}

// --- Track A: EVM deployment (phases E0/E1; see ROADMAP.md) ------------------

/// Configure EVM signing and broadcast: the EVM RPC canister principal, the
/// threshold ECDSA key name (dfx_test_key locally, test_key_1/key_1 on ICP),
/// the target chain id, and optional custom JSON-RPC URLs (required for chains
/// without an EVM RPC preset, e.g. a local anvil or Base Sepolia).
#[ic_cdk::update(guard = "is_admin")]
fn evm_set_config(
    evm_rpc: String,
    key_name: String,
    chain_id: u64,
    rpc_urls: Vec<String>,
) -> Result<(), String> {
    evm::set_config(evm_rpc, key_name, chain_id, rpc_urls)
}

#[ic_cdk::query]
fn evm_get_config() -> Option<evm::EvmConfig> {
    evm::get_config()
}

/// What a send caps its fees at when the fee-history read fails outcall
/// consensus (crates/authority, `evm::fees`): a max fee and a tip in gwei,
/// or none to let such a send fail. Kept across evm_set_config.
#[ic_cdk::update(guard = "is_admin")]
fn evm_set_fee_fallback(fallback: Option<evm::FeeFallback>) -> Result<(), String> {
    evm::set_fee_fallback(fallback)
}

// --- ic-name-service hook (names.rs) -----------------------------------------

/// Turn on the announce hook: after each successful install, tell the
/// name service canister `canister` about it under `<handle>/<label>`.
/// Operators: controllers or the admin allowlist, like set_pricing.
#[ic_cdk::update(guard = "is_admin")]
fn names_set_config(canister: String, handle: String) -> Result<(), String> {
    names::set_config(canister, handle)
}

#[ic_cdk::update(guard = "is_admin")]
fn names_clear_config() {
    names::clear_config()
}

#[ic_cdk::query]
fn names_get_config() -> Option<names::NamesConfig> {
    names::get_config()
}

// --- Activity feeds (docs/GOVERNANCE.md, section 6; feed.rs) ------------------

/// Mirror the governor's proposals, ballots and outcomes into this
/// canister's own feed (`GET /feed`), polled every few minutes. The
/// governor must control this canister: the feed says who governs ic-git,
/// so it cannot be pointed at a canister that does not. `None` stops it.
#[ic_cdk::update(guard = "is_admin")]
fn feed_set_governor(governor: Option<candid::Principal>) -> Result<(), String> {
    if let Some(p) = &governor {
        if !ic_cdk::api::is_controller(p) {
            return Err(format!("{p} does not control this canister, so it is not its governor"));
        }
    }
    feed::set_governor(governor);
    Ok(())
}

#[ic_cdk::query]
fn feed_governor() -> Option<candid::Principal> {
    feed::governor()
}

/// Ask the governor what changed now rather than at the next poll. Returns
/// how many events that added to the feed.
#[ic_cdk::update(guard = "is_admin")]
async fn feed_poll_governor() -> Result<u64, String> {
    feed::poll_governor().await
}

/// The canister's own EOA (EIP-55). Derived from the threshold ECDSA public
/// key on first call, cached after. Fund this address with native gas on the
/// target chain; the canister pays for its own deploys.
#[ic_cdk::update(guard = "is_admin")]
async fn evm_address() -> Result<String, String> {
    evm::address().await
}

/// E0 signing spine: send a plain value transfer from the canister EOA.
/// `value_wei` is a decimal string. Returns the tx hash.
#[ic_cdk::update(guard = "is_admin")]
async fn evm_send(to: String, value_wei: String) -> Result<evm::TxOutcome, String> {
    evm::send_value(to, value_wei).await
}

/// E1: deploy init bytecode as a CREATE transaction from the canister EOA.
/// Returns the deterministic contract address immediately (no receipt wait);
/// confirm with evm_receipt. Appends to the EVM provenance log.
#[ic_cdk::update(guard = "is_admin")]
async fn evm_deploy(bytecode_hex: String, gas_limit: u64) -> Result<evm::TxOutcome, String> {
    // Hex in, bytes out: the signing side takes decoded bytecode, so this
    // endpoint decodes on the way in. The candid signature is unchanged.
    let bytecode = ic_git_types::deploy::decode_bytecode_hex(&bytecode_hex)?;
    Ok(evm::deploy_bytecode(String::new(), bytecode, gas_limit, String::new(), None).await?)
}

/// Poll a transaction receipt. None while still pending. A found receipt is
/// folded into any matching deploy record's receipt_status, same as the
/// automatic post-broadcast poll.
#[ic_cdk::update(guard = "is_admin")]
async fn evm_receipt(tx_hash: String) -> Result<Option<evm::ReceiptSummary>, String> {
    evm::receipt(tx_hash).await
}

/// The EVM provenance log: (repo, commit, chain, address, tx, bytecode
/// hash, ok) per deploy attempt. Repo and commit are empty for direct-hex
/// deploys. An ok record means the broadcast was accepted; receipt_status
/// carries the mined outcome once the automatic receipt poll (or an
/// evm_receipt call) has seen it. With a repo named, that repo's records,
/// its newest 200, oldest first; with none, the newest 200 across every
/// repo. Until 2026-11 it took no argument and answered with every record
/// of every repo.
#[ic_cdk::query]
fn evm_deploy_history(repo: Option<String>) -> Vec<evm::EvmDeployRecord> {
    evm::history(repo.as_deref())
}

/// The stored next EVM nonce: the nonce after the last broadcast a provider
/// accepted. Sends use the higher of this and the confirmed count.
#[ic_cdk::query]
fn evm_next_nonce() -> Option<u64> {
    evm::next_nonce()
}

/// Forget the stored next nonce. Only for a transaction that was accepted
/// and then dropped from every mempool, which leaves a gap every later send
/// waits behind; on a merely slow one, the next send would replace it.
/// A send of the git canister's record never seen to land may then go out
/// again, as one of its module's sends (own_records).
#[ic_cdk::update(guard = "is_admin")]
fn evm_reset_nonce() {
    evm::reset_next_nonce()
}

/// Point the canister at its deployed ProvenanceRegistry contract.
#[ic_cdk::update(guard = "is_admin")]
fn evm_set_registry(address: String) -> Result<(), String> {
    evm::set_registry(address)
}

#[ic_cdk::query]
fn evm_get_registry() -> Option<String> {
    evm::get_registry()
}

/// Write a repo's provenance to the on-chain registry: set(repo, tip commit,
/// sha256 of its EVM artifact). The canister's EOA is the registry's owner, so
/// this transaction is the canister's own attestation.
#[ic_cdk::update]
async fn evm_registry_publish(repo: String) -> Result<evm::TxOutcome, String> {
    tenancy::can_admin(&repo, &caller(), operator())?;
    // Resolve the record before charging: a publish that cannot happen costs
    // nothing.
    evm::require_publish_target()?;
    let record = provenance::tip_record(&repo).await?;
    publish_checked(&repo, &record).await
}

/// Write a *site* repo's provenance to the registry under the key
/// `<repo>#site` -- NOT the bare repo name, which belongs to the repo's
/// deploy-artifact record: set("<repo>#site", served commit, sha256 of the served
/// entrypoint blob). Read it back with `get("<repo>#site")`; `get("<repo>")`
/// returns the deploy record, or an all-zero struct if there is none.
/// No EVM deploy config needed -- the attested artifact is the frontend file
/// itself, so a client can verify a served page against the canister's own
/// on-chain attestation.
#[ic_cdk::update]
async fn evm_registry_publish_site(repo: String) -> Result<evm::TxOutcome, String> {
    tenancy::can_admin(&repo, &caller(), operator())?;
    evm::require_publish_target()?;
    let record = provenance::site_record(&repo).await?;
    publish_checked(&repo, &record).await
}

/// Publish `ic-git#canister`: the commit this canister was built from and
/// the sha256 of its installed module. A controller only -- the governor
/// calls it right after it installs an upgrade (docs/GOVERNANCE.md,
/// section 5). Paid by the canister, as no repo is being served. A
/// publish that fails is kept and tried again until it lands
/// (own_records), and the answer says so.
#[ic_cdk::update]
async fn registry_publish_canister(
    commit: String,
    module_sha256: String,
) -> Result<evm::TxOutcome, String> {
    if !ic_cdk::api::is_controller(&caller()) {
        return Err("only a controller of this canister can publish its record".to_string());
    }
    let record = provenance::canister_record(&commit, &module_sha256)?;
    own_records::ask(record, ic_git_authority::peer::canister_info).await
}

/// What the replicas compare of a DNS lookup's answer (dns_proof): the
/// lookups prove a repo may hold the domains its site names.
#[ic_cdk::query]
fn dns_transform(args: ic_git_authority::dns_proof::TransformArgs) -> ic_git_authority::dns_proof::HttpRequestResult {
    ic_git_authority::dns_proof::transform(args)
}

/// ic-git's own records whose publish has not landed (own_records): the
/// last that each governor asked for, and why it waits. Public, as the
/// records are.
#[ic_cdk::query]
fn registry_pending_records() -> Vec<own_records::PendingRecord> {
    own_records::pending()
}

/// Publish a record asked of the git side, once the checks made before the
/// ask hold again: the caller may have lost the repo, or the registry been
/// unset, while it waited.
async fn publish_checked(repo: &str, record: &provenance::Record) -> Result<evm::TxOutcome, String> {
    tenancy::can_admin(repo, &caller(), operator())?;
    evm::require_publish_target()?;
    publish_charged(repo, record).await
}

/// Charge the repo for a registry publish, and give back what a failed one
/// did not use: all of it when it failed before any outcall, the price less
/// the outcalls it made when no provider can hold the transaction (a read,
/// the signature, or a definite refusal failed). When a provider may hold it,
/// the gas may be spent and the full charge stays.
async fn publish_charged(
    repo: &str,
    record: &provenance::Record,
) -> Result<evm::TxOutcome, String> {
    let cost = tenancy::pricing().evm_action;
    let payer = tenancy::charge_action(repo, cost, "registry publish")?;
    provenance::publish(record, payer).await.map_err(|e| {
        tenancy::refund_action(payer, e.refundable(cost));
        e.message
    })
}

// --- Track S: Solana signing spine (phase S0; see VISION.md section 4) -------

/// Configure Solana signing and broadcast: the SOL RPC canister principal
/// (mainnet: tghme-zyaaa-aaaar-qarca-cai), the threshold Schnorr key name
/// (dfx_test_key locally, test_key_1/key_1 on ICP), the target cluster
/// ("mainnet" / "devnet" / "testnet"), and optional custom JSON-RPC URLs.
#[ic_cdk::update(guard = "is_admin")]
fn sol_set_config(
    sol_rpc: String,
    key_name: String,
    cluster: String,
    rpc_urls: Vec<String>,
) -> Result<(), String> {
    sol::set_config(sol_rpc, key_name, cluster, rpc_urls)
}

#[ic_cdk::query]
fn sol_get_config() -> Option<sol::SolConfig> {
    sol::get_config()
}

/// The canister's own Solana address (base58 of its threshold Ed25519 public
/// key). Derived on first call, cached after. Fund it (devnet: airdrop) and
/// the canister pays its own fees.
#[ic_cdk::update(guard = "is_admin")]
async fn sol_address() -> Result<String, String> {
    sol::address().await
}

/// Lamport balance of the canister's own address (finalized commitment).
#[ic_cdk::update(guard = "is_admin")]
async fn sol_balance() -> Result<u64, String> {
    sol::balance().await
}

/// S0 signing spine: send a system transfer from the canister's address.
/// Returns the transaction signature; confirm with sol_signature_status.
#[ic_cdk::update(guard = "is_admin")]
async fn sol_send(to: String, lamports: u64) -> Result<sol::SolTxOutcome, String> {
    sol::send_lamports(to, lamports).await
}

/// Confirmation status of a transaction signature: null while the cluster
/// does not know it, otherwise the confirmation level, slot, and whether the
/// transaction succeeded on-chain. The sol analog of evm_receipt.
#[ic_cdk::update(guard = "is_admin")]
async fn sol_signature_status(signature: String) -> Result<Option<sol::SolSigStatus>, String> {
    sol::signature_status(signature).await
}

// --- R6 spike: interpret a wasm32-wasip1 module in-canister ------------------

#[derive(candid::CandidType)]
struct RunReport {
    output: String,
    output_len: u64,
    exit_code: i32,
    instructions: u64,
}

fn run_and_measure(wasm: &[u8]) -> Result<RunReport, String> {
    let (r, instructions) = metered(|| interp::run_wasip1(wasm));
    let r = r?;
    Ok(RunReport {
        output: String::from_utf8_lossy(&r.output).into_owned(),
        output_len: r.output.len() as u64,
        exit_code: r.exit_code,
        instructions,
    })
}

/// Interpret a wasm32-wasip1 module (as bytes) with wasmi + a minimal WASI host,
/// returning captured stdout/stderr, exit code, and the instruction cost of the
/// interpretation. This is the harness rustc.wasm will eventually run in.
#[ic_cdk::update(guard = "is_admin")]
fn run_wasm(module: Vec<u8>) -> Result<RunReport, String> {
    run_and_measure(&module)
}

/// Self-contained demo: compile WAT (R0) to a wasip1 module in-canister, then
/// interpret it (R6) -- source -> wasm -> interpreted-run, all on-chain, with
/// the interpretation cost measured.
#[ic_cdk::update(guard = "is_admin")]
fn run_wat(text: String) -> Result<RunReport, String> {
    let wasm = compile::compile_wat_checked(&text)?;
    run_and_measure(&wasm)
}

// --- wallet standards: ICRC-10 and ICRC-21 -----------------------------------
//
// A wallet signing for a user asks the target canister for a readable
// description of the call first, and refuses to sign without one. See
// consent.rs for the messages; a method absent there is refused, not
// signed blind.

#[ic_cdk::query]
fn icrc10_supported_standards() -> Vec<consent::Standard> {
    consent::supported_standards()
}

#[ic_cdk::update]
fn icrc21_canister_call_consent_message(req: consent::ConsentMessageRequest) -> consent::ConsentMessageResponse {
    consent::consent_message(req)
}

ic_cdk::export_candid!();
