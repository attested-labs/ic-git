//! ic-git's git canister (docs/CANISTER_SPLIT.md, phase 3 step 12c): the
//! build for the new canister. Objects, refs and repos, both git services
//! over smart HTTP, `/site/`, the git half of `/api`, push tokens and
//! signed pushes. The authority is another canister, named at init,
//! reached by messages (ic_git_git::peer); what it decides about a repo
//! arrives at the authority-facing endpoints below, from its principal
//! alone, and nothing else may write there.

// The shared crate.
use ic_git_common::httpjson::git_response;
use ic_git_common::{clock, httpjson, ingress, kv};
// The git side (crates/git).
use ic_git_git::{api, certify, for_authority, jobs, mirror, outbox, pack, peer, pulls, receive, signed_push, site, smart_http, store, sweep, to_authority, tokens, transfer};
use ic_git_git::mirror::Charged;
use ic_git_types::authority_side::{Event, Published};
use ic_git_types::git_side::{GitSide, Standing};
use ic_git_types::oid::Oid;
use ic_git_types::side::Reply;
use ic_git_types::wire::{self, Staged};

#[cfg(test)]
mod both_sides;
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

/// What the canister is told once, at install: the authority it answers
/// to, whose principal alone may write the mirrors and ask what they
/// govern.
#[derive(candid::CandidType, serde::Deserialize)]
struct InitArg {
    authority: candid::Principal,
}

/// The authority is the authority canister, by messages to whatever
/// principal `peer::AUTHORITY` names. Done first in init and post_upgrade,
/// before anything can ask. This canister's operator rule is
/// `is_operator`, which the push-policy mirror spares tokens by.
fn install_sides() {
    to_authority::install(&peer::AUTHORITY_CANISTER);
}

/// This canister as the authority sees it (for_authority::Git).
static GIT: for_authority::Git = for_authority::Git { is_operator };

#[ic_cdk::init]
fn init(arg: InitArg) {
    // The authority's principal alone passes `from_authority`: anonymous
    // would let anyone through, and this canister never calls itself.
    if arg.authority == candid::Principal::anonymous() {
        ic_cdk::trap("the authority cannot be the anonymous principal");
    }
    if arg.authority == ic_cdk::api::canister_self() {
        ic_cdk::trap("the authority cannot be this canister");
    }
    peer::AUTHORITY.set(arg.authority);
    install_sides();
    auth::init_with_caller();
    store::init_schema_version();
    arm_push_cert_seed();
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
    arm_push_cert_seed();
    // What this side has not yet told the authority: the outbox. It
    // survives in stable memory; its timer does not.
    outbox::resume();
    // A canister that thawed after an import before the close was kept
    // imports no more (transfer::import_closed).
    transfer::close_import_if_thawed();
    // The certification tree is heap state: from stable memory again,
    // as far as this message's budget goes, and the rest in their own.
    certify::rebuild(certify::IN_UPGRADE);
    // Each site host runs the module this build carries, and has the
    // copy of its site it is due: in timer steps.
    ic_git_git::site_hosts::resume();
}

#[ic_cdk::query]
fn get_authority() -> Option<candid::Principal> {
    peer::AUTHORITY.get()
}

/// Publish this canister's record, `ic-git#git`: the commit it was built
/// from and the sha256 of its installed module. A controller only -- its
/// governor calls it right after it installs an upgrade (docs/GOVERNOR.md),
/// as ic-git's does with `registry_publish_canister` there. This canister
/// holds no keys: the authority publishes, after reading the module hash
/// the IC holds for this canister and refusing a record that names
/// another. The answer is the governor's log line. Then the record of the
/// site host module this canister carries, `ic-git#site-host`, with the
/// same commit (docs/LARGE_SITES.md, section 1), which the authority sends
/// once the git record has gone out: at once, or, when that is kept to be
/// tried again, when it lands (own_records).
#[ic_cdk::update]
async fn registry_publish_canister(commit: String, module_sha256: String) -> Result<Published, String> {
    if !ic_cdk::api::is_controller(&caller()) {
        return Err("only a controller of this canister can publish its record".to_string());
    }
    use ic_git_types::side::Failure;
    let git = to_authority::publish_git_record(&commit, &module_sha256).await;
    // Then the record of the site host module this build carries, with the
    // same commit: its hash is this code's (site_hosts::module_hash), and
    // the answer stays the git record's. Asked whenever the authority may
    // have taken the git record's ask: it holds this one until the git
    // record has gone out for the module this canister runs, sends it
    // then, and drops it if that record is neither out nor kept. What came
    // of it is in the authority's feed.
    if !matches!(git, Err(Failure::NotDelivered(_))) {
        if let Some(hash) = ic_git_git::site_hosts::module_hash() {
            let site_host = to_authority::publish_site_host_record(&commit, &hash).await;
            ic_cdk::println!("ic-git#site-host {hash}: {site_host:?}");
        }
    }
    match git {
        Ok(answer) => answer,
        // The call never ran there: nothing was published. Its answer was
        // lost: the authority may have gone on to publish, and its feed
        // says; a second ask would pay for a second record.
        Err(Failure::NotDelivered(e)) => Err(format!("the authority was not reached ({e}); nothing published")),
        Err(Failure::Lost(e)) => Err(format!("the authority's answer was lost ({e}); the record may have been published, see the authority's feed before asking again")),
    }
}

/// What this canister holds in cycles. Public, as its controller is a
/// governor and `canister_status` answers controllers alone: the
/// authority asks it before a top-up (docs/CANISTER_SPLIT.md, step 12d),
/// and so can anyone watching the canister.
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

// --- the authority's messages -----------------------------------------------

/// Guard: the caller is the authority (peer::AUTHORITY).
fn from_authority() -> Result<(), String> {
    peer::AUTHORITY.check_caller(&caller())
}

/// What this side answers in this canister it answers at once; the
/// `Reply` is the interface's, for the build where it may not.
fn answered<T>(reply: Reply<T>) -> T {
    match reply {
        Ok(v) => v,
        Err(f) => ic_cdk::trap(format!("the git side did not answer itself: {f}")),
    }
}

// The authority's messages (ic_git_types::wire), each from its principal
// alone: the mirrors, the asks of steps 7 and 10, and the site config.

/// `GitSide::set_deploy_configs`: the deploy-config mirror.
#[ic_cdk::update(guard = "from_authority")]
async fn set_deploy_configs(m: wire::SetDeployConfigs) {
    answered(GIT.set_deploy_configs(&m.repo, m.seq, m.configs).await)
}

/// `GitSide::set_push_policy`: the push-policy mirror.
#[ic_cdk::update(guard = "from_authority")]
async fn set_push_policy(m: wire::SetPushPolicy) {
    answered(GIT.set_push_policy(&m.repo, m.seq, m.policy).await)
}

/// `GitSide::set_cover`: what a payer's balance covers, by which a push
/// nobody would pay for is refused before it is taken in.
#[ic_cdk::update(guard = "from_authority")]
async fn set_cover(m: wire::SetCover) {
    answered(GIT.set_cover(m.payer, m.seq, m.cover).await)
}

/// `GitSide::set_approved`: the approved-commits mirror, followed once
/// taken (jobs::follow_approvals).
#[ic_cdk::update(guard = "from_authority")]
async fn set_approved(m: wire::SetApproved) {
    answered(GIT.set_approved(&m.repo, m.seq, m.approved, m.retry, m.deploys).await)
}

/// `GitSide::set_site`: serve the repo from `root`; the authority decided
/// who may.
#[ic_cdk::update(guard = "from_authority")]
async fn set_site(m: wire::SetSite) -> Result<(), String> {
    answered(GIT.set_site(&m.repo, m.root).await)
}

/// `GitSide::set_site_domains`: the site's own domains; the authority
/// decided who may.
#[ic_cdk::update(guard = "from_authority")]
async fn set_site_domains(m: wire::SetSiteDomains) -> Result<(), String> {
    answered(GIT.set_site_domains(&m.repo, m.domains, m.proven.unwrap_or_default(), m.seen).await)
}

/// `GitSide::set_site_host`: turn the site's host on, with the cycles
/// sent with the call, or off, its cycles handed to the authority in a
/// call of their own (`site_host_returned`); the authority decided who
/// may, and charged for it. What this canister kept of the cycles sent
/// the authority reads from the IC, not from this answer.
#[ic_cdk::update(guard = "from_authority")]
async fn set_site_host(m: wire::SetSiteHost) -> Result<ic_git_types::git_side::SiteHostChange, String> {
    answered(GIT.set_site_host(&m.repo, m.on, m.cycles).await).answer
}

/// `GitSide::site_hosts`: every site host and what it holds. An
/// authority from before 2026-12-22 tops up from it; one from after reads
/// it once, to take the hosts made before then on its record.
#[ic_cdk::update(guard = "from_authority")]
async fn site_hosts(_m: wire::SiteHosts) -> Vec<ic_git_types::git_side::SiteHostOf> {
    answered(GIT.site_hosts().await)
}

/// `GitSide::site_host_cycles`: what the hosts of these repos hold, a
/// page of them at most, read from the IC all at once.
#[ic_cdk::update(guard = "from_authority")]
async fn site_host_cycles(m: wire::SiteHostCycles) -> Vec<ic_git_types::git_side::SiteHostOf> {
    answered(GIT.site_host_cycles(m.repos).await)
}

/// A repo's site host, if it has one: its canister, the module and
/// commit it runs and serves, and how the last copy went.
#[ic_cdk::query]
fn get_site_host(repo: String) -> Option<ic_git_git::site_hosts::SiteHost> {
    ic_git_git::site_hosts::get(&repo)
}

/// The SHA-256 of the site host module this canister carries and
/// installs: every site host it made runs it (docs/LARGE_SITES.md,
/// section 1). `None` in a build without one.
#[ic_cdk::query]
fn site_host_module() -> Option<String> {
    ic_git_git::site_hosts::module_hash()
}

/// `GitSide::check_new_repo`: would the repo be created? Its label.
#[ic_cdk::update(guard = "from_authority")]
async fn check_new_repo(m: wire::CheckNewRepo) -> Result<String, String> {
    answered(GIT.check_new_repo(&m.name).await)
}

/// `GitSide::create_repo`: idempotent, as the authority holds the name.
#[ic_cdk::update(guard = "from_authority")]
async fn create_repo(m: wire::CreateRepo) -> Result<(), String> {
    answered(GIT.create_repo(&m.name).await)
}

/// `GitSide::has_commit`.
#[ic_cdk::update(guard = "from_authority")]
async fn has_commit(m: wire::HasCommit) -> bool {
    match Oid::try_from(m.oid.as_slice()) {
        Ok(oid) => answered(GIT.has_commit(&m.repo, &oid).await),
        Err(_) => false,
    }
}

/// `GitSide::reset_history`.
#[ic_cdk::update(guard = "from_authority")]
async fn reset_history(m: wire::ResetHistory) -> Result<u64, String> {
    match Oid::try_from(m.commit.as_slice()) {
        Ok(commit) => answered(GIT.reset_history(&m.repo, &commit).await),
        Err(_) => Err("a commit id is 20 bytes".into()),
    }
}

/// `GitSide::standings`.
#[ic_cdk::update(guard = "from_authority")]
async fn standings(m: wire::Standings) -> Vec<Standing> {
    answered(GIT.standings(&m.repo, m.keys).await)
}

/// `GitSide::record_artifact`, staged: the head of the encoded `Attested`
/// (for_authority::staged_record).
#[ic_cdk::update(guard = "from_authority")]
fn record_artifact(m: wire::RecordArtifact) -> Result<Staged, String> {
    for_authority::staged_record(&m.repo, &m.kind)
}

/// `GitSide::release_job`, staged: the head of the encoded `Release`
/// (for_authority::staged_release).
#[ic_cdk::update(guard = "from_authority")]
fn release_job(m: wire::ReleaseJob) -> Result<Staged, String> {
    for_authority::staged_release(&m.repo)
}

/// The rest of a staged reply, chunk by chunk.
#[ic_cdk::update(guard = "from_authority")]
fn reply_chunk(m: wire::ReplyChunk) -> Result<Vec<u8>, String> {
    for_authority::reply_chunk(m.handle, m.index)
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
    /// GET /api/...: the git side's read-only JSON for the repo browser
    /// (see api.rs); the authority canister answers its own routes.
    Api { url: String },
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

#[ic_cdk::query(guard = "query_only")]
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

#[ic_cdk::query(guard = "query_only")]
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
            jobs::follow_approvals(&repo, None, None).await;
            git_response(200, RESULT, outcome.report)
        }
        _ => git_response(404, "text/plain", b"not found\n".to_vec()),
    }
}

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

/// The git side's routes of /api (api.rs); the authority canister
/// answers its own.
fn api_route(url: &str) -> HttpResponse {
    let path = http::extract_path(url);
    match httpjson::ApiPath::parse(path) {
        Some(req) => api::handle(&req, url),
        None => httpjson::error(404, "not found"),
    }
}

// --- candid admin API (guard = is_admin, see is_operator) --------------------

/// Canonical (inflated) object bytes: "<type> <len>\0" + content.
#[ic_cdk::query(guard = "query_only")]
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

/// One page of the look for stored trees that are not in git's form
/// (operators; store::unformed_page): from the first object with no
/// oid, then after the oid each page names as its `next`, until a page
/// names none. It changes nothing; an update for the instructions a
/// page of inflates may take, as `restream_objects` is.
#[ic_cdk::update(guard = "is_admin")]
fn unformed_trees(after: Option<String>) -> Result<store::Unformed, String> {
    let after = after.map(|a| store::parse_oid(&a)).transpose()?;
    let mut more = || ic_cdk::api::instruction_counter() < store::RESTREAM_INSTRUCTIONS;
    Ok(store::unformed_page(after.as_ref(), store::RESTREAM_PAGE, &mut more))
}

/// One page of the sweep (operators; ic_git_git::sweep): every object no
/// ref of any repo reaches is erased. Of a frozen store: `freeze`, this
/// until it answers `done`, then `unfreeze`.
#[ic_cdk::update(guard = "is_admin")]
fn sweep_objects() -> Result<sweep::Swept, String> {
    let mut more = || ic_cdk::api::instruction_counter() < store::RESTREAM_INSTRUCTIONS;
    sweep::page(&mut more)
}

// --- the move to the git canister (docs/CANISTER_SPLIT.md, step 13) ---------
//
// The freeze, the paged export and its digest (ic_git_git::transfer), and
// the import: at the cut this canister, frozen, pulls every git-side record
// from umobs, digests its copy, and thaws once the digests agree.

/// Freeze the git side (operators): pushes, push tokens, new repos, site
/// configs and the object admin calls are refused, naming the cut; reads
/// and the authority's own decisions go on.
#[ic_cdk::update(guard = "is_admin")]
fn freeze() -> Result<(), String> {
    transfer::freeze()
}

/// Thaw it (operators). The digest, if one was taken, is forgotten; an
/// import that is running finishes frozen.
#[ic_cdk::update(guard = "is_admin")]
fn unfreeze() -> Result<(), String> {
    transfer::unfreeze()
}

#[ic_cdk::query]
fn frozen() -> bool {
    transfer::frozen()
}

/// Name the one canister that may read the export besides operators
/// (operators).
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
/// where the last page said.
#[ic_cdk::update]
fn export_page(cursor: Option<transfer::Cursor>) -> Result<transfer::Page, String> {
    transfer::may_export(&caller(), operator())?;
    transfer::export_page(cursor)
}

/// One step of the digest over the same records (operators and the
/// importer; frozen only): called until it says done.
#[ic_cdk::update]
fn digest_step() -> Result<transfer::Digest, String> {
    transfer::may_export(&caller(), operator())?;
    transfer::digest_step()
}

/// The digest so far, if one was started since the freeze: on an
/// importer, its copy's, once every page is taken.
#[ic_cdk::query]
fn get_digest() -> Option<transfer::Digest> {
    transfer::digest()
}

/// Pull every git-side record from `source` (operators), a page a tick,
/// then digest the copy. This canister must be frozen, and `source` must
/// have named it as the importer. An import that stopped short resumes
/// from the page it stopped at; one with every page starts over.
#[ic_cdk::update(guard = "is_admin")]
fn import_start(source: candid::Principal) -> Result<(), String> {
    transfer::import_start(source, ic_cdk::api::canister_self())
}

/// How far the import is: pages, records and bytes taken, whether every
/// page is in, the copy's digest once it is, and why it stopped if it did.
#[ic_cdk::query]
fn import_status() -> Option<transfer::ImportStatus> {
    transfer::import_status()
}

/// Forget the import on record, not what it copied (operators).
#[ic_cdk::update(guard = "is_admin")]
fn import_reset() -> Result<(), String> {
    transfer::import_reset()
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

/// The one operator rule, this canister's own (operators are not
/// mirrored; the authority keeps its own): controllers and the admin
/// allowlist, never this canister. `operator()` and the `is_admin` guard
/// apply it to the caller; the push-token checks apply it to a token's
/// minter; the push-policy mirror spares an operator's tokens by it.
#[cfg(not(test))]
fn is_operator(p: &candid::Principal) -> bool {
    *p != ic_cdk::api::canister_self() && (ic_cdk::api::is_controller(p) || auth::is_principal_authorized(*p).unwrap_or(false))
}

/// In this crate's tests, which run with no canister to ask for its
/// controllers: the authority's rule, the same two halves, whose
/// controllers a test sets (`tenancy::set_test_controller`).
#[cfg(test)]
fn is_operator(p: &candid::Principal) -> bool {
    ic_git_authority::tenancy::is_operator(p)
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

/// Guard: a query answered as a query alone (ic_git_common::ingress,
/// `QUERY_ONLY`). Run as an update it is refused, from a canister too,
/// which no ingress filter sees; an operator's is not.
fn query_only() -> Result<(), String> {
    ingress::query_only(operator)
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

/// This canister's side of the filter: the git side's rules and answers,
/// this canister's operators, and a push read as `push_at_ingress` reads
/// it.
struct Ingress;

impl ingress::Filter for Ingress {
    fn rule(&self, method: &str) -> Option<ingress::Rule> {
        ic_git_git::ingress::rule(method)
    }
    fn is_operator(&self, who: &candid::Principal) -> bool {
        is_operator(who)
    }
    fn signed_in(&self, method: &str, who: &candid::Principal, arg: &[u8]) -> Result<(), String> {
        ic_git_git::ingress::signed_in(method, who, arg)
    }
    fn inspect(&self, _method: &str, _who: &candid::Principal, arg: &[u8]) -> Result<(), String> {
        push_at_ingress(arg)
    }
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
    // The anonymous principal is refused by the list itself (ic-dev-kit-rs
    // 0.5.0), which also answers no for it whatever it holds.
    auth::add_principal(principal)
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
    auth::remove_principal(principal).map(|_| ())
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
#[ic_cdk::query(guard = "query_only")]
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
#[ic_cdk::query(guard = "query_only")]
fn list_pulls(repo: String, open: bool, from: u64, max: u32) -> pulls::PullPage {
    pulls::list(&repo, open, from, max)
}

/// One pull request, with where its branches are now.
#[ic_cdk::query]
fn get_pull(repo: String, id: u64) -> Option<pulls::PullView> {
    pulls::get(&repo, id)
}

#[ic_cdk::query(guard = "query_only")]
fn list_refs(repo: String) -> Vec<(String, String)> {
    store::list_refs(&repo)
        .into_iter()
        .map(|(name, oid)| (name, store::oid_hex(&oid)))
        .collect()
}

#[ic_cdk::query(guard = "query_only")]
fn list_repos() -> Vec<String> {
    store::list_repos()
}

#[ic_cdk::query]
fn get_site(repo: String) -> Option<site::SiteConfig> {
    site::get_config(&repo)
}

/// Whose a domain is: the repo whose site holds it, and the nearest held
/// domain above it (site.rs `domain_site`).
#[ic_cdk::query]
fn get_domain_site(domain: String) -> ic_git_types::git_side::DomainSite {
    site::domain_site(&domain)
}

// --- wallet standards: ICRC-10 and ICRC-21 -----------------------------------
//
// A wallet signing for a user asks the target canister for a readable
// description of the call first, and refuses to sign without one. See
// ic_git_common::consent for the answer and this side's consent.rs for the
// messages; a method absent there is refused, not signed blind.

#[ic_cdk::query]
fn icrc10_supported_standards() -> Vec<ic_git_common::consent::Standard> {
    ic_git_common::consent::supported_standards()
}

#[ic_cdk::update]
fn icrc21_canister_call_consent_message(req: ic_git_common::consent::ConsentMessageRequest) -> ic_git_common::consent::ConsentMessageResponse {
    ic_git_common::consent::consent_message(req, &[ic_git_git::consent::describe])
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use ic_git_common::ingress;
    use ic_git_git::ingress::{rule, RULES};

    /// A method without a rule is refused at ingress: the list is held to
    /// the service, and the service to the list.
    #[test]
    fn every_method_has_its_ingress_rule() {
        let did = include_str!("../git.did");
        assert_eq!(ingress::against_did(did, rule), Vec::<String>::new());
        assert_eq!(ingress::stale(did, RULES), Vec::<String>::new());
    }

    /// The methods the Rust exports and `git.did` leaves out on purpose,
    /// each with its reason. None today: every method is in the file.
    const HIDDEN: &[&str] = &[];

    /// `git.did` is written by hand, and it is what dfx, tools/governor.sh,
    /// the console and a wallet encode with: it says what the Rust says,
    /// method for method and type for type. Until 2026-12 only its method
    /// names were held to anything (the ingress rules, above), so a type
    /// changed in the Rust and not in the file passed.
    #[test]
    fn the_did_is_the_service() {
        let drift = did_drift(include_str!("../git.did"), &super::__export_service(), HIDDEN);
        assert_eq!(drift, Vec::<String>::new(), "canisters/git/git.did is not what the Rust exports");
    }

    /// Where the service the Rust exports and the committed `.did` part:
    /// a method one side has and the other has not, a method whose type
    /// is not the same on both, the init argument. `hidden` names the
    /// methods the Rust exports and the `.did` leaves out on purpose;
    /// one that is listed there and is not such a method is reported
    /// too, so the list cannot go stale. The types are compared as
    /// candid compares them (candid::types::subtype::equal, what
    /// candid_parser's service_equal runs), each method by itself so
    /// that every difference is named, not the first alone.
    fn did_drift(did: &str, rust: &str, hidden: &[&str]) -> Vec<String> {
        use candid::types::{subtype::equal, Type, TypeInner};
        use candid_parser::utils::CandidSource;
        use std::collections::{BTreeMap, HashSet};
        let (mut env, theirs) = CandidSource::Text(did).load().expect("the .did parses");
        let (env2, ours) = CandidSource::Text(rust).load().expect("the export parses");
        let theirs = theirs.expect("the .did has a service");
        let ours = env.merge_type(env2, ours.expect("the export has a service"));
        let split = |t: &Type| match env.trace_type(t).expect("a service").as_ref() {
            TypeInner::Class(args, service) => (args.clone(), service.clone()),
            _ => (Vec::new(), t.clone()),
        };
        let methods = |t: &Type| env.as_service(t).expect("a service").iter().cloned().collect::<BTreeMap<String, Type>>();
        let ((init_did, service_did), (init_rust, service_rust)) = (split(&theirs), split(&ours));
        let (in_did, in_rust) = (methods(&service_did), methods(&service_rust));
        let same = |a: &Type, b: &Type| equal(&mut HashSet::new(), &env, a, b);
        let mut out = Vec::new();
        if init_did.len() != init_rust.len() || init_did.iter().zip(&init_rust).any(|(a, b)| same(a, b).is_err()) {
            out.push(format!("init: the .did takes ({}), the Rust ({})", list(&init_did), list(&init_rust)));
        }
        for (name, t) in &in_rust {
            match in_did.get(name) {
                Some(_) if hidden.contains(&name.as_str()) => out.push(format!("{name}: listed as hidden, and in the .did")),
                Some(d) => {
                    if let Err(e) = same(d, t) {
                        out.push(format!("{name}: the .did says {d}, the Rust {t} ({e})"));
                    }
                }
                None if hidden.contains(&name.as_str()) => {}
                None => out.push(format!("{name}: in the Rust, not in the .did")),
            }
        }
        for name in in_did.keys().filter(|n| !in_rust.contains_key(*n)) {
            out.push(format!("{name}: in the .did, not in the Rust"));
        }
        for name in hidden.iter().filter(|n| !in_rust.contains_key(**n)) {
            out.push(format!("{name}: listed as hidden, not in the Rust"));
        }
        out
    }

    fn list(types: &[candid::types::Type]) -> String {
        types.iter().map(|t| t.to_string()).collect::<Vec<_>>().join(", ")
    }

    /// A query that reads more than one record has the guard that keeps
    /// it from running as an update, and one the authority reads as a
    /// message has none.
    #[test]
    fn a_query_answered_as_a_query_alone_is_guarded() {
        assert_eq!(ingress::unguarded(include_str!("lib.rs"), rule), Vec::<String>::new());
        for m in ["http_request", "http_request_streaming_callback", "get_object", "list_repos"] {
            assert_eq!(rule(m), Some(ingress::QUERY_ONLY), "{m}");
        }
        for m in ["get_site", "get_domain_site", "get_authority", "cycle_balance"] {
            assert_eq!(rule(m), Some(ingress::READ), "{m}");
        }
    }

    /// A Host that could be a domain and that no site here holds is
    /// answered 404, at every path but the domains file: the canister's
    /// own routes, its sites under `/site/` among them, answer at its own
    /// hosts only. Until 2026-12 such a Host -- a domain its site gave up
    /// and the boundary nodes still route here, or, while a move was two
    /// changes, one being moved from one site to another -- fell through
    /// to them, and any site here, the index and the API were served on
    /// that domain's origin (an audit medium).
    #[test]
    fn a_domain_nobody_holds_is_served_nothing() {
        use ic_dev_kit_rs::http::HttpRequest;
        use ic_git_git::store::{self, ObjectType};
        use ic_git_git::{mirror, site};
        store::create_repo("web").unwrap();
        assert!(mirror::set_approved("web", 1, None));
        let page = store::put_object(ObjectType::Blob, b"<h1>web</h1>");
        let mut root = b"100644 index.html\0".to_vec();
        root.extend_from_slice(page.as_slice());
        let tree = store::put_object(ObjectType::Tree, &root);
        let commit = store::put_object(ObjectType::Commit, format!("tree {}\n\nweb\n", store::oid_hex(&tree)).as_bytes());
        store::set_ref("web", &store::head_target("web").unwrap(), commit).unwrap();
        site::set_config("web", String::new()).unwrap();
        site::set_domains("web", vec!["held.example".into()], vec!["held.example".into()]).unwrap();
        let get = |host: Option<&str>, url: &str| {
            let headers = host.map(|h| vec![("host".to_string(), h.to_string())]).unwrap_or_default();
            let res = super::routed(&HttpRequest { method: "GET".into(), url: url.into(), headers, body: vec![] });
            (res.status_code, String::from_utf8_lossy(&res.body).to_string())
        };
        let canister = "34koz-jyaaa-aaaab-ahejq-cai.icp0.io";
        // At its own hosts the canister is itself; at the held domain the
        // site is the whole origin.
        for host in [None, Some(canister), Some("localhost:4943")] {
            assert_eq!(get(host, "/site/web/").1, "<h1>web</h1>", "{host:?}");
            assert_eq!(get(host, "/").0, 200, "{host:?}");
        }
        assert_eq!(get(Some("held.example"), "/").1, "<h1>web</h1>");
        // At a domain nobody holds: nothing of it, at any path, but the
        // domains file.
        for host in ["gone.example", "Gone.Example:443", "www.held.example"] {
            for url in ["/", "/site/web/", "/site/web/index.html", "/api/repos", "/web.git/info/refs?service=git-upload-pack", "/index.html"] {
                let (status, body) = get(Some(host), url);
                assert_eq!(status, 404, "{host} {url}: {body}");
                assert!(!body.contains("web"), "{host} {url}: {body}");
            }
            assert_eq!(get(Some(host), "/.well-known/ic-domains"), (200, "held.example\n".to_string()));
        }
    }

    /// A browser asks for a file whose name needs escaping (Next.js names
    /// its dynamic routes' folders `[param]`) percent-encoded, and the
    /// gateway checks the answer at the decoded path: the site is read at
    /// that path too, on the canister's host and at a domain.
    #[test]
    fn a_site_file_is_found_by_its_decoded_path() {
        use ic_dev_kit_rs::http::HttpRequest;
        use ic_git_git::store::{self, ObjectType};
        use ic_git_git::{mirror, site};
        store::create_repo("next").unwrap();
        assert!(mirror::set_approved("next", 1, None));
        let tree_of = |entries: &[(&str, &str, &ic_git_git::store::Oid)]| {
            let mut body = Vec::new();
            for (mode, name, oid) in entries {
                body.extend_from_slice(format!("{mode} {name}\0").as_bytes());
                body.extend_from_slice(oid.as_slice());
            }
            store::put_object(ObjectType::Tree, &body)
        };
        let index = store::put_object(ObjectType::Blob, b"<h1>next</h1>");
        let chunk = store::put_object(ObjectType::Blob, b"export const pool = 1;");
        let spaced = store::put_object(ObjectType::Blob, b"spaced");
        let pool = tree_of(&[("100644", "layout.js", &chunk)]);
        let root = tree_of(&[("40000", "[pool]", &pool), ("100644", "a b.txt", &spaced), ("100644", "index.html", &index)]);
        let commit = store::put_object(ObjectType::Commit, format!("tree {}\n\nnext\n", store::oid_hex(&root)).as_bytes());
        store::set_ref("next", &store::head_target("next").unwrap(), commit).unwrap();
        site::set_config("next", String::new()).unwrap();
        site::set_domains("next", vec!["next.example".into()], vec!["next.example".into()]).unwrap();
        let get = |host: Option<&str>, url: &str| {
            let headers = host.map(|h| vec![("host".to_string(), h.to_string())]).unwrap_or_default();
            let res = super::routed(&HttpRequest { method: "GET".into(), url: url.into(), headers, body: vec![] });
            (res.status_code, String::from_utf8_lossy(&res.body).to_string())
        };
        for (host, prefix) in [(None, "/site/next"), (Some("next.example"), "")] {
            for path in ["/%5Bpool%5D/layout.js", "/[pool]/layout.js", "/%5bpool%5d/layout.js?v=1"] {
                assert_eq!(get(host, &format!("{prefix}{path}")), (200, "export const pool = 1;".to_string()), "{host:?} {path}");
            }
            assert_eq!(get(host, &format!("{prefix}/a%20b.txt")), (200, "spaced".to_string()), "{host:?}");
            assert_eq!(get(host, &format!("{prefix}/%FF")).0, 404, "{host:?}: an escape that is not UTF-8 is no file");
        }
        assert_eq!(get(None, "/.well-known%2Fic-domains").1, "next.example\n", "the domains file by its decoded path too");
    }
}
