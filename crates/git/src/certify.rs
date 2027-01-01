//! Response certification for what the git canister serves (VISION.md,
//! F0.5). The IC's HTTP gateway at a non-raw host, and at every custom
//! domain, which has no raw form, passes a response to the browser only
//! with a certificate the subnet signed over it, so a replica that
//! answers a query with other bytes is caught at the gateway, with no
//! client change. The raw hosts pass everything, as before, and the
//! verifying clients (core/verifier.js) go on checking by hash: a
//! certificate says the subnet served these bytes, the registry record
//! says they are the committed ones.
//!
//! What is certified, at the canister's own host: every URL a site
//! answers (`/site/<repo>`, `/site/<repo>/`, and each file and directory
//! of the bundle under them, as site.rs `serve_url` answers them: the
//! bare `/site/<repo>` with a redirect to the root, when there is one),
//! the 404 for any other URL under a site, the 404 for a repo with no
//! site, `/.well-known/ic-domains`, the index at `/`, and the canister's
//! 404 at every other path (the root wildcard), each with the request's
//! Host and method (GET and HEAD) for the canister's own host as `here`
//! names it, `<id>.icp0.io`, but the domains file, which is the same
//! answer on every host and covers the response alone. Every answer of the
//! `/site` family there carries the sandbox (site.rs `SITE_SANDBOX`),
//! which is one of the certified headers: the sites share the host's
//! origin, and the sandbox gives each page one of its own. At a site's
//! own domains (docs/TENANCY.md, "Custom domains"): every URL of the
//! site, `/` and `/<path>`, and its 404 for the rest, each certified
//! with the request's Host and method (GET and HEAD), since the tree is
//! one tree for every host and the gateway matches it by the path: a
//! domain's `/` is told from another's, and from the canister host's own
//! index at `/`, by the Host the certificate covers.
//!
//! A file past one answer is served in chunks (site.rs `CHUNK`), and each
//! is certified on its own, at the file's URL, for each host and method:
//! the first is the URL's own entry, the answer to a request without
//! `Range`; each next one is certified with the request's `Range` in the
//! hash too (`chunk_cel`), the `Range` the verifying gateway sends for it,
//! and every entry covers the `Content-Range` that places a chunk in the
//! file. Each chunk counts as a file against the caps. A site's miss is
//! its fallback page, where its bundle has one (site.rs `FALLBACK_PAGE`),
//! certified with 200 where its 404 would be.
//!
//! Nothing is declared uncertified. The protocol's "no certification"
//! expression holds for every Host: the gateway would pass anything at
//! that path, at the canister host and at every domain alike, where the
//! origin is a site's and is not sandboxed. What cannot be certified
//! ahead is refused by the verifying gateway instead, at every host, and
//! read at the raw host, where every client reads it (core/verifier.js,
//! the console's routes): the git protocol, whose answers depend on the
//! request body and are checked by the client against its refs
//! (ARCHITECTURE.md, "Trust model"), and `/api`. A site of more than
//! `SITE_FILE_CAP` files has no entries rather than some: the raw host
//! and the verifying clients serve it. At its domains, which have no raw
//! host, a site of more pages than are certified there (`SITE_FILE_CAP`,
//! `DOMAIN_ENTRY_CAP`) answers one certified 404 that says so, at every
//! path (`refuse`, site.rs `too_large`), and a list that adds a domain to
//! such a site is refused (site.rs `set_domains`). Until 2026-12 each of
//! these was declared uncertified, the root wildcard among them, so a
//! replica that lies could pass any page at a domain wherever its site
//! had none, and any page at the canister host under a site past the cap
//! (audit 2026-12-05).
//!
//! One tree, matched by the path, has edges. Where a domain's site has a
//! page, the canister host answers the same path with something else
//! (its index at `/`, a 404, a site under `/site/`), and that answer is
//! certified beside it (a "shadow"), and so is every other domain's 404
//! (a "cross"), so no host loses the path: a path with an entry for one
//! host and none for another cannot be witnessed for the other, since
//! its exact entry sits above the root wildcard the other's 404 is at.
//! The canister's index is such an entry at `/` whatever the domains
//! have, so a domain's 404 is crossed there too. The API, the feeds and
//! the git protocol have no fixed answer, so at a domain page under
//! `/api/`, `/feed/` or a `.git/` path the canister host has no shadow
//! (`canister_host_answer`): its answer there is refused, as it is at
//! every other path. Under `/site/` the canister host holds its sites at
//! exact leaves and under wildcards more specific than the root's, so a
//! domain's 404 is certified at each of those too (crosses again: at
//! each `/site/<repo>` wildcard and at the `/site` wildcard, and at every
//! URL of every site). The crosses number every domain times every such
//! path, so `CROSS_CAP` bounds them for the canister as a whole, and what
//! does not fit is left out by kind, the last first: the sites' URLs,
//! then the other domains' paths, then the wildcards. A domain's 404 at
//! a path whose cross was left out fails the gateway's check; its pages
//! do not. And the Host an entry covers is the domain as it is written,
//! which is what a browser sends: a request whose Host spells it
//! otherwise (a port, capitals, a trailing dot) is routed to the site
//! and given no entry, so the gateway refuses it. A domain no site holds
//! is answered 404 (site.rs `host_of`) and has no entry, as no Host has
//! but the canister's own and its sites' domains: the gateway refuses
//! what is served there, the domains file alone excepted. A domain that
//! moves from one
//! site to another (site.rs `set_domains`, with its proof) moves in one
//! message: the holder's entries at it go and the taker's are made
//! (`domains_taken`), so no certified state has it no site's, or still
//! the holder's. A holder too large for the domains it had takes a turn
//! in the rebuild's steps after it, since it may fit the ones it keeps.
//!
//! Until 2026-12 the canister host's entries covered the response and
//! not the Host (audit 2026-12-05; docs/TENANCY.md, "Custom domains"), so
//! a replica that lies could pass at a domain what was certified for the
//! canister host at the same path: its index, its 404, or another site's
//! page under `/site/`. They cover the Host now, for the host `here`
//! names, and a Host it does not name -- the canister's id under another
//! gateway domain, or with a prefix -- has no entry: the verifying
//! gateway refuses what is served there, and the raw host serves it.
//!
//! The tree is heap state: rebuilt from stable memory at install and
//! upgrade (`rebuild`) and recomputed for a site whenever what it serves
//! can change (`site_changed`: the config, the domains, the served
//! commit, a push, a ref written by an operator; `repos_changed` for the
//! index). The rebuild is every site's every file, read and hashed
//! again, and no one message holds that for any number of sites: it
//! goes site by site and page by page for as long as its message's
//! budget lasts (`IN_UPGRADE`), and what is left is done in messages of
//! its own, one after another on a timer (`IN_UPDATE` each). Until a
//! site's turn it has no entries, as a site past the cap has none: the
//! verifying gateway refuses its pages, at the canister host and at its
//! domains, while the raw host serves them and the verifying clients
//! check them by hash as ever. A domain has no raw host, so the sites
//! with domains are first, within the upgrade's own message while they
//! fit. A site that changes while it waits is certified then and there,
//! as far as that message's budget goes (`IN_UPDATE`), as any change of
//! a site is; what is left of it goes on in the steps.
//! `sites_to_certify` says how many wait. Each URL is certified with the
//! answer `serve` builds for it, from the blob one walk of the bundle
//! found there (site.rs `Bundle::answers`), so the certified bytes and
//! the served bytes are one function's answer. Body hashes are kept by
//! blob, so a push that changes one file hashes one file.

use crate::site;
use crate::store::Oid;
use ic_certification::HashTree;
use ic_dev_kit_rs::http::HttpResponse;
use ic_http_certification::{
    DefaultFullCelExpression, DefaultResponseOnlyCelExpression, HttpCertification, HttpCertificationPath,
    HttpCertificationTree, HttpCertificationTreeEntry, HttpRequest as CertRequest,
};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// How many URLs (files, and directories with an index) a site may have
/// and be certified. Each is one hash at every change of the site and
/// one tree entry; past this the site has no entries: the verifying
/// gateway refuses it, and the raw host and the verifying clients serve
/// it as before. At its domains it answers `site::too_large`.
pub const SITE_FILE_CAP: usize = 2000;

/// How many entries a site's domains may add (its URLs, times its
/// domains, times the two methods); past this the site is not served at
/// its domains, which answer `site::too_large` (`refuse`), and a list
/// that adds a domain to it is refused (site.rs `set_domains`).
///
/// The caps here are measured (canbench 0.6, ic-http-certification
/// 4.0.1, this workspace's release profile, 2026-11-18): an entry into
/// the tree or out of it is about 1.1 million instructions, whatever it
/// certifies, and a message has 40 billion. A push to a site replaces
/// every entry it has (`site_entries`), so a site at this cap is 12,000
/// of them, 14 billion; at 16,000, which this was, the push did not fit
/// its message.
pub const DOMAIN_ENTRY_CAP: usize = 6_000;

/// How many crosses there may be in the canister: every domain's 404, for
/// the two methods, at the wildcards over the canister host's sites, at
/// the paths of the other domains' sites, and at the URLs of the canister
/// host's sites. Each is a tree entry and no hash, and all of them can
/// come or go in one message (the first domain named, a domain's last
/// given up, a cap crossed by a push): 4,000 are 3.5 billion instructions
/// each way, beside the 370 million of comparing them at every change of
/// a site. At 32,000, which the cap on the last kind alone was, entering
/// them took 34 to 42 billion. What does not fit is left out by kind
/// (`crosses`), and a domain's 404 at such a path fails the gateway's
/// check rather than passing certified.
pub const CROSS_CAP: usize = 4_000;

/// The response headers the certificate covers: what a client reads
/// (shared with the site hosts, ic_git_serve::cert).
use ic_git_serve::cert::CERTIFIED_HEADERS;

/// The methods a domain's entries are made for: the request's method is
/// in its hash.
use ic_git_serve::cert::METHODS;

/// The canister's own hosts at the verifying gateway: its id under
/// `icp0.io`, as a browser spells it. Its answers there are certified
/// for each of these and each method, the Host in the hash, as a
/// domain's are (`Certs`), so that an answer certified for the canister
/// host cannot be passed off at a site's domain: until 2026-12 they
/// covered the response alone, and a replica that lies could show at a
/// domain the canister's index, its 404, or another site's page under
/// `/site/` (audit 2026-12-05, a residual). A host not named here -- the
/// id under another gateway domain (`icp1.io`, `icp.net`), with a prefix
/// (`x--<id>`), or under a gateway domain yet to come -- has no entry,
/// and the verifying gateway refuses what is served there; the raw host
/// serves it all, as ever. A local build names its gateway's hosts too
/// (`IC_GIT_LOCAL_HOSTS`, comma-separated, each after `<id>.`: the e2e's
/// `localhost:<port>`), which a release does not (tools/build-env.sh).
fn here() -> &'static [String] {
    static HOSTS: OnceLock<Vec<String>> = OnceLock::new();
    HOSTS.get_or_init(|| {
        let id = own_id();
        let mut hosts = vec![format!("{id}.icp0.io")];
        if let Some(local) = option_env!("IC_GIT_LOCAL_HOSTS") {
            hosts.extend(local.split(',').map(str::trim).filter(|h| !h.is_empty()).map(|h| format!("{id}.{h}")));
        }
        hosts
    })
}

/// This canister's id, as text. Off the IC (tests), a fixed one.
fn own_id() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        ic_cdk::api::canister_self().to_text()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        TEST_ID.to_string()
    }
}

#[cfg(not(target_arch = "wasm32"))]
const TEST_ID: &str = "rrkah-fqaaa-aaaaa-aaaaq-cai";

/// The canister host's certification of one answer: an entry for each of
/// its hosts and methods (`here`, `METHODS`), keyed by them.
type Certs = BTreeMap<(String, String), HttpCertification>;

/// The canister host's certification of a chunk past the first (site.rs
/// `CHUNK`): as `certify_here`, with the request's `Range` in the hash.
fn certify_here_chunk(mut res: HttpResponse, body_hash: Option<[u8; 32]>, start: usize) -> Certs {
    set_expression(&mut res, chunk_text());
    let mut out = Certs::new();
    for host in here() {
        for method in METHODS {
            if let Some(c) = certify_chunk(method, "/", host, start, &res, body_hash) {
                out.insert((host.clone(), method.to_string()), c);
            }
        }
    }
    out
}

/// An answer of the canister host's, certified as it is served there:
/// with the full expression, for each of its hosts and methods.
fn certify_here(mut res: HttpResponse, body_hash: Option<[u8; 32]>) -> Certs {
    set_expression(&mut res, full_text());
    let mut out = Certs::new();
    for host in here() {
        for method in METHODS {
            if let Some(c) = certify_full(method, "/", host, &res, body_hash) {
                out.insert((host.clone(), method.to_string()), c);
            }
        }
    }
    out
}

fn insert_all(path: &HttpCertificationPath, cs: &Certs) {
    for c in cs.values() {
        insert(path, c);
    }
}

fn delete_all(path: &HttpCertificationPath, cs: &Certs) {
    for c in cs.values() {
        delete(path, c);
    }
}

fn cel() -> &'static DefaultResponseOnlyCelExpression<'static> {
    static CEL: OnceLock<DefaultResponseOnlyCelExpression<'static>> = OnceLock::new();
    CEL.get_or_init(|| ic_git_serve::cert::response_only(&CERTIFIED_HEADERS))
}

/// The domain form: the request's Host and method are in the hash too.
fn full_cel() -> &'static DefaultFullCelExpression<'static> {
    static CEL: OnceLock<DefaultFullCelExpression<'static>> = OnceLock::new();
    CEL.get_or_init(|| ic_git_serve::cert::full(&["host"], &CERTIFIED_HEADERS))
}

/// The form of a chunk past the first: the request's `Range` is in the
/// hash too, as the gateway asks for each next chunk (site.rs
/// `chunk_asked`), so each chunk is the answer to its own request. The
/// first chunk is the answer to a request without `Range` and has the
/// path's own entry, in the full form.
fn chunk_cel() -> &'static DefaultFullCelExpression<'static> {
    static CEL: OnceLock<DefaultFullCelExpression<'static>> = OnceLock::new();
    CEL.get_or_init(|| ic_git_serve::cert::full(&["host", "range"], &CERTIFIED_HEADERS))
}

fn cel_text() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| cel().to_string())
}

fn full_text() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| full_cel().to_string())
}

fn chunk_text() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| chunk_cel().to_string())
}

/// The header every certified response carries, naming what its
/// certificate covers. Part of the response before it is hashed, so
/// site.rs puts it on every answer of `serve` and on the pages beside
/// it; `attach` replaces it when the entry it found covers otherwise.
pub fn expression_header() -> (String, String) {
    ic_git_serve::cert::expression_header(cel_text())
}

use ic_git_serve::cert::set_expression;

/// What an entry's certificate covers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// The response, at its path.
    Response,
    /// The response, at its path, for the request's Host and method.
    Full,
    /// A chunk past the first, at its path, for the request's Host,
    /// method and `Range`.
    Chunk,
}

impl Kind {
    fn text(self) -> &'static str {
        match self {
            Kind::Response => cel_text(),
            Kind::Full => full_text(),
            Kind::Chunk => chunk_text(),
        }
    }
}

/// A site's entries at its own domains.
#[derive(Default)]
struct Domain {
    /// (host, method, path): each URL of the site.
    exact: BTreeMap<(String, String, String), HttpCertification>,
    /// (host, method, path): the chunks past the first of each URL
    /// answered in chunks (site.rs `CHUNK`), the second first.
    chunks: BTreeMap<(String, String, String), Vec<HttpCertification>>,
    /// (host, method): the site's miss for every other path, at the root
    /// wildcard: its fallback page or its 404 (site.rs `miss`).
    miss: BTreeMap<(String, String), HttpCertification>,
    /// The site has more pages than are certified at its domains
    /// (`fits`): it has no page there, and its 404 is `site::too_large`,
    /// which is what it answers at every path (`too_large_at_domains`).
    too_large: bool,
}

#[derive(Default)]
struct State {
    /// Exact URLs at the canister host: every file and directory of
    /// every certified site, and the index at `/`.
    exact: BTreeMap<String, Certs>,
    /// The chunks past the first of each such URL answered in chunks
    /// (site.rs `CHUNK`), the second first.
    chunks: BTreeMap<String, Vec<Certs>>,
    /// The domains file, `/.well-known/ic-domains`: the same answer on
    /// every host, the domains' and any the gateways have, so its entry
    /// covers the response alone.
    domains_file: Option<HttpCertification>,
    /// Per certified site, the wildcard under `/site/<repo>`: its miss. A
    /// site past the cap has none, nor one a rebuild has not reached.
    sites: BTreeMap<String, Certs>,
    /// The wildcard under `/site`: the 404 for a repo with no site.
    no_site: Option<Certs>,
    /// The root wildcard: the canister host's 404 (`site::not_found`).
    root: Option<Certs>,
    /// Per repo, its entries at its domains.
    domains: BTreeMap<String, Domain>,
    /// The canister host's answers at the paths of the domains' sites
    /// that have no exact entry of their own.
    shadow: BTreeMap<String, Certs>,
    /// (host, method, path): each domain's 404 at the exact paths it
    /// has no page at and another host has an entry at: the paths of
    /// other domains' sites, and the URLs of the sites at the canister
    /// host.
    cross: Cross,
    /// (host, method, prefix): each domain's 404 at the canister host's
    /// wildcards, `/site` and each `/site/<repo>`.
    cross_wild: Cross,
    /// The sha256 of each blob served, by oid, and of each chunk of one
    /// answered in chunks, by oid and chunk.
    bodies: BTreeMap<Vec<u8>, [u8; 32]>,
    /// The sites a rebuild has not reached, with no entries until their
    /// turn, and the sites a domain move sent back to it, which keep theirs
    /// until then (`domains_taken`): (whether it has no domain, the repo),
    /// so the ones with domains are first.
    pending: BTreeSet<(bool, String)>,
    /// The site a rebuild is part-way through.
    work: Option<Work>,
    /// Per repo, what its entries were last made from (`made_from`):
    /// a change that leaves it as it was makes nothing again.
    made: BTreeMap<String, String>,
    /// In tests, a smaller cap.
    cap: usize,
    /// `CROSS_CAP`; in tests, a smaller one.
    cross_cap: usize,
    /// `DOMAIN_ENTRY_CAP`; in tests, a smaller one.
    domain_cap: usize,
}

type Cross = BTreeMap<(String, String, String), HttpCertification>;

/// A site being certified: its bundle, and how far into it the entries
/// are made. In one message for a change of the site; over as many as it
/// takes in a rebuild.
struct Work {
    repo: String,
    bundle: site::Bundle,
    /// The first page with no entries yet.
    next: usize,
    /// The site's domains, when its pages are certified at them.
    hosts: Vec<String>,
    /// The chunks past the first of the pages certified so far: each
    /// counts as a page against the caps (`SITE_FILE_CAP`,
    /// `DOMAIN_ENTRY_CAP`), which the walk of the bundle counted without
    /// them, since a blob's size is known only once it is read.
    extra: usize,
    /// The chunks took the site past `SITE_FILE_CAP`: it has no entries
    /// at the canister host, as if its pages had (`over`), and `finish`
    /// has nothing to close.
    over: bool,
}

/// What a rebuild may spend of the message that starts it, at install
/// and upgrade, in instructions: a third of the 300 billion such a
/// message has, so a canister whose sites fit is whole when the upgrade
/// ends, as it was when the rebuild was one message whatever it took.
pub const IN_UPGRADE: u64 = 100_000_000_000;

/// What a rebuild may spend of an update's message or a timer's: half of
/// their 40 billion. The half left is for the page in hand when the
/// budget ends (at most a blob of `site::MAX_FILE`, inflated and hashed
/// chunk by chunk in under eight billion: a 9.96 MB one is 2.3 billion,
/// measured, and 1.2 billion once its hashes are kept) and for the
/// shadows and crosses after it (`between`).
pub const IN_UPDATE: u64 = 20_000_000_000;

/// How far a step of a rebuild may go: to an instruction count of its
/// message. Off the IC there is no count: tests set a number of pages.
struct Meter {
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    limit: u64,
    #[cfg(not(target_arch = "wasm32"))]
    pages: std::cell::Cell<usize>,
}

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    static STEP_PAGES: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    static CHANGE_PAGES: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

impl Meter {
    fn new(limit: u64) -> Meter {
        Meter {
            limit,
            #[cfg(not(target_arch = "wasm32"))]
            pages: std::cell::Cell::new(if limit == u64::MAX { usize::MAX } else { STEP_PAGES.with(|p| p.get()) }),
        }
    }

    /// A change of one site: as far as `IN_UPDATE` of the message it is
    /// made in, the rest in a rebuild's steps (`site_entries`). Off the IC
    /// a test sets a number of pages for it, apart from a step's.
    fn change() -> Meter {
        Meter {
            limit: IN_UPDATE,
            #[cfg(not(target_arch = "wasm32"))]
            pages: std::cell::Cell::new(CHANGE_PAGES.with(|p| p.get())),
        }
    }

    /// A page was certified.
    fn page(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        self.pages.set(self.pages.get().saturating_sub(1));
    }

    fn spent(&self) -> bool {
        #[cfg(target_arch = "wasm32")]
        {
            ic_cdk::api::instruction_counter() >= self.limit
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.pages.get() == 0
        }
    }
}

fn exact_path(path: &str) -> HttpCertificationPath<'static> {
    HttpCertificationPath::exact(path.to_string())
}

fn wildcard_path(prefix: &str) -> HttpCertificationPath<'static> {
    HttpCertificationPath::wildcard(prefix.to_string())
}

thread_local! {
    static TREE: RefCell<HttpCertificationTree> = RefCell::new(HttpCertificationTree::default());
    static STATE: RefCell<State> =
        RefCell::new(State { cap: SITE_FILE_CAP, cross_cap: CROSS_CAP, domain_cap: DOMAIN_ENTRY_CAP, ..State::default() });
}

/// How many body hashes are kept before the cache starts over. A site
/// changed after that hashes every page again, which a change's budget
/// holds to its message (`site_entries`).
const BODY_CACHE: usize = 20_000;

/// The request a domain's entry is made for: the method and the Host,
/// which are what its hash covers (the path is the tree's).
fn request(method: &str, path: &str, host: &str) -> CertRequest<'static> {
    request_with(method, path, vec![("host".to_string(), host.to_string())])
}

fn request_with(method: &str, path: &str, headers: Vec<(String, String)>) -> CertRequest<'static> {
    ic_git_serve::cert::request(method, path, headers)
}

/// The request for the chunk at byte `start`, as the gateway sends it:
/// the method, the Host and `Range: bytes=<start>-`.
fn chunk_request(method: &str, path: &str, host: &str, start: usize) -> CertRequest<'static> {
    request_with(
        method,
        path,
        vec![("host".to_string(), host.to_string()), ic_git_serve::cert::range_header(start)],
    )
}

/// The certification of a response `serve` or its neighbours gave:
/// `None` only for a response without the expression header, which none
/// of theirs is.
fn certify(res: &HttpResponse, body_hash: Option<[u8; 32]>) -> Option<HttpCertification> {
    ic_git_serve::cert::certify_response(cel(), res, body_hash)
}

fn certify_full(method: &str, path: &str, host: &str, res: &HttpResponse, body_hash: Option<[u8; 32]>) -> Option<HttpCertification> {
    ic_git_serve::cert::certify_full(full_cel(), &request(method, path, host), res, body_hash)
}

fn certify_chunk(method: &str, path: &str, host: &str, start: usize, res: &HttpResponse, body_hash: Option<[u8; 32]>) -> Option<HttpCertification> {
    ic_git_serve::cert::certify_full(chunk_cel(), &chunk_request(method, path, host, start), res, body_hash)
}

/// The body hash of a blob, or of its chunk `chunk` when it is answered
/// in chunks, kept by oid (and chunk).
fn body_hash(s: &mut State, oid: &Oid, chunk: Option<usize>, body: &[u8]) -> [u8; 32] {
    let mut key = oid.as_slice().to_vec();
    if let Some(i) = chunk {
        key.extend_from_slice(&(i as u32).to_be_bytes());
    }
    if let Some(h) = s.bodies.get(&key) {
        return *h;
    }
    if s.bodies.len() >= BODY_CACHE {
        s.bodies.clear();
    }
    let h: [u8; 32] = Sha256::digest(body).into();
    s.bodies.insert(key, h);
    h
}

fn insert(path: &HttpCertificationPath, c: &HttpCertification) {
    #[cfg(test)]
    TOUCHED.with(|t| t.borrow_mut().push(path.to_expr_path()));
    TREE.with(|t| t.borrow_mut().insert(&HttpCertificationTreeEntry::new(path, c)));
}

fn delete(path: &HttpCertificationPath, c: &HttpCertification) {
    #[cfg(test)]
    TOUCHED.with(|t| t.borrow_mut().push(path.to_expr_path()));
    TREE.with(|t| t.borrow_mut().delete(&HttpCertificationTreeEntry::new(path, c)));
}

#[cfg(test)]
thread_local! {
    /// The paths the tree was changed at, entries in or out: the tree's
    /// root follows its shape, which follows the order of the changes, so
    /// two trees of the same leaves may differ there.
    static TOUCHED: RefCell<Vec<Vec<String>>> = const { RefCell::new(Vec::new()) };
}

/// The tree's root, as the IC certifies it: set after every change.
fn publish() {
    let root = TREE.with(|t| t.borrow().root_hash());
    #[cfg(target_arch = "wasm32")]
    ic_cdk::api::certified_data_set(root);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = root;
}

/// Start over from stable memory: at install, after an upgrade, and when
/// an import has copied another canister's sites here. The canister
/// host's own answers first, and then the sites, one by one until
/// `limit` instructions of this message are spent (`IN_UPGRADE`,
/// `IN_UPDATE`); the rest in messages of their own (`step`), from a
/// timer. A site has no entries until its turn.
pub fn rebuild(limit: u64) {
    TREE.with(|t| *t.borrow_mut() = HttpCertificationTree::default());
    let (cap, cross_cap, domain_cap) = STATE.with(|s| (s.borrow().cap, s.borrow().cross_cap, s.borrow().domain_cap));
    STATE.with(|s| *s.borrow_mut() = State { cap, cross_cap, domain_cap, ..State::default() });
    // The catch-all, spelled as the protocol spells it: the wildcard of
    // the empty path.
    let root = certify_here(site::not_found(), None);
    insert_all(&HttpCertificationPath::wildcard(""), &root);
    STATE.with(|s| s.borrow_mut().root = Some(root));
    let no_site = certify_here(site::sandboxed(site::no_site()), None);
    insert_all(&HttpCertificationPath::wildcard("/site"), &no_site);
    STATE.with(|s| s.borrow_mut().no_site = Some(no_site));
    domains_entry();
    index_entry();
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        for (repo, cfg) in site::all_configs() {
            s.pending.insert((site::domains_here(&repo, &cfg).is_empty(), repo));
        }
    });
    if step(limit) {
        arm();
    }
}

/// How many sites a rebuild has yet to certify: until it has, the
/// verifying gateway refuses their pages.
pub fn sites_to_certify() -> u64 {
    STATE.with(|s| {
        let s = s.borrow();
        (s.pending.len() + usize::from(s.work.is_some())) as u64
    })
}

/// Go on with a rebuild, until `limit` instructions of this message are
/// spent: the site in hand from the page it stopped at, then the sites
/// that wait, the ones with domains first (a domain is where waiting
/// costs most: see the module's note). At least one page a step, so that
/// every step ends nearer the end. Whether any is left.
fn step(limit: u64) -> bool {
    let meter = Meter::new(limit);
    let more = STATE.with(|s| {
        let s = &mut *s.borrow_mut();
        loop {
            let mut work = match s.work.take() {
                Some(work) => work,
                None => {
                    let Some((_, repo)) = s.pending.pop_first() else { break };
                    clear(s, &repo);
                    match begin(s, &repo).1 {
                        Some(work) => work,
                        None => {
                            if meter.spent() {
                                break;
                            }
                            continue;
                        }
                    }
                }
            };
            if !advance(s, &mut work, &meter) {
                s.work = Some(work);
                break;
            }
            finish(s, work);
            if meter.spent() {
                break;
            }
        }
        // The pages made so far have their shadows and crosses: no host
        // loses a path between the steps.
        between(s);
        s.work.is_some() || !s.pending.is_empty()
    });
    publish();
    more
}

thread_local! {
    /// The rebuild whose steps a timer is taking: counted, so that the
    /// timer of one a later rebuild replaced takes no more.
    static CHAIN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The steps left of the rebuild just started: the next as soon as the
/// canister is idle, and each one after it from the one before. A step
/// that trapped ends its chain, and what waits stays without entries
/// (`sites_to_certify` shows it) until a site changes, each for itself,
/// or a rebuild starts over, at the next upgrade: nothing
/// runs the step again, since one that traps once would trap every
/// time, at 40 billion instructions a try.
fn arm() {
    let chain = CHAIN.with(|c| {
        c.set(c.get() + 1);
        c.get()
    });
    next_step(chain);
}

#[cfg(not(any(test, feature = "testing")))]
fn next_step(chain: u64) {
    ic_cdk_timers::set_timer(std::time::Duration::ZERO, async move {
        if CHAIN.with(|c| c.get()) == chain && step(IN_UPDATE) {
            next_step(chain);
        }
    });
}

/// Tests take the steps themselves; a timer cannot fire outside a
/// canister.
#[cfg(any(test, feature = "testing"))]
fn next_step(_chain: u64) {}

/// What a site serves may have changed: its config, its domains, its
/// served commit, a push, a ref an operator wrote. A site a rebuild has
/// not reached is certified here, as far as the message's budget goes,
/// and waits no longer than that (`site_entries`).
pub fn site_changed(repo: &str) {
    // Its site host, if it has one, is copied to (site_hosts.rs).
    crate::site_hosts::changed(repo);
    // A change that left the site as it was has nothing to make again: a
    // push to a branch the site does not serve, a ballot that moved
    // nothing. Until 2026-12 each took the site's every entry out of the
    // tree and walked its bundle to put them back.
    let from = made_from(repo);
    if STATE.with(|s| s.borrow().made.get(repo) == Some(&from)) {
        return;
    }
    // A repo with no site, before and after, has nothing here: a push to
    // it recomputes nothing.
    if site_entries(repo) {
        STATE.with(|s| between(&mut s.borrow_mut()));
        publish();
    }
}

/// Domains moved from `holder`'s site to `repo`'s, in one change of the
/// configs (site.rs `set_domains`): the holder's entries at `lost` go,
/// and nothing else of it is touched, its other domains and its pages at
/// the canister host keeping their entries as they are; `repo`'s site is
/// certified as any change of a site is. Both in this message, so no
/// certified state has the domain with neither site's entries, or with
/// the holder's still in the tree, where a replica that lies could pass
/// the holder's page at it.
///
/// The holder's entries come out without a walk of its bundle: at most
/// one site's domain entries (`DOMAIN_ENTRY_CAP`), each about 1.1 million
/// instructions, before the taker's change starts on its budget, which
/// is the message's instruction count (`Meter::change`): what they take
/// is taken from that budget, not added to the message.
///
/// A holder too large for the domains it had (`refuse`) may fit the ones
/// it keeps, and nothing else would certify it again: its list is
/// unchanged, so a call that names it changes nothing. It takes a turn in
/// the rebuild's steps, among the sites that wait, keeping its one 404 at
/// those domains, certified and served as before, until then; its turn
/// makes its pages there if they fit now. In the steps, and not in this
/// message, which is the taker's.
pub fn domains_taken(repo: &str, holder: &str, lost: &[String]) {
    // Either site's host, if it has one, is sent its list (site_hosts.rs).
    crate::site_hosts::changed(repo);
    crate::site_hosts::changed(holder);
    let again = STATE.with(|s| {
        let s = &mut *s.borrow_mut();
        drop_hosts(s, holder, lost);
        let again = s.domains.get(holder).is_some_and(|d| d.too_large);
        if again {
            s.pending.insert((false, holder.to_string()));
        }
        again
    });
    site_entries(repo);
    STATE.with(|s| between(&mut s.borrow_mut()));
    publish();
    if again {
        arm();
    }
}

/// Out with a site's entries at some of its domains, and their place in
/// its turn of a rebuild: the pages it made there so far (in hand, or
/// waiting after a change of its own was cut short), and the ones it
/// would make. A site left with no entries at any domain, and none to
/// make, has none here, as one that never had a domain.
fn drop_hosts(s: &mut State, repo: &str, lost: &[String]) {
    s.made.remove(repo);
    if let Some(w) = s.work.as_mut().filter(|w| w.repo == repo) {
        w.hosts.retain(|h| !lost.contains(h));
    }
    let Some(d) = s.domains.get_mut(repo) else { return };
    d.exact.retain(|(host, _, path), c| {
        let keep = !lost.contains(host);
        if !keep {
            delete(&HttpCertificationPath::exact(path.clone()), c);
        }
        keep
    });
    d.chunks.retain(|(host, _, path), cs| {
        let keep = !lost.contains(host);
        if !keep {
            for c in cs.iter() {
                delete(&exact_path(path), c);
            }
        }
        keep
    });
    d.miss.retain(|(host, _), c| {
        let keep = !lost.contains(host);
        if !keep {
            delete(&HttpCertificationPath::wildcard(""), c);
        }
        keep
    });
    let making = s.work.as_ref().is_some_and(|w| w.repo == repo && !w.hosts.is_empty());
    if d.exact.is_empty() && d.miss.is_empty() && !making {
        s.domains.remove(repo);
    }
}

/// The domains file changed.
pub fn domains_changed() {
    domains_entry();
    publish();
}

/// The list of repos changed: the index at `/`.
pub fn repos_changed() {
    index_entry();
    publish();
}

const DOMAINS_URL: &str = "/.well-known/ic-domains";

fn domains_entry() {
    let path = exact_path(DOMAINS_URL);
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        if let Some(old) = s.domains_file.take() {
            delete(&path, &old);
        }
        if let Some(c) = certify(&site::domains_response(), None) {
            insert(&path, &c);
            s.domains_file = Some(c);
        }
    });
}

/// The canister's index at `/`: an exact entry of the canister host's,
/// whatever the domains' sites have there (each domain's 404 is
/// certified beside it, `crosses`).
fn index_entry() {
    exact_entry("/", site::index_response());
}

/// One of the canister host's own exact entries, made again.
fn exact_entry(url: &str, res: HttpResponse) {
    let path = HttpCertificationPath::exact(url.to_string());
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        if let Some(old) = s.exact.remove(url) {
            delete_all(&path, &old);
        }
        let cs = certify_here(res, None);
        insert_all(&path, &cs);
        s.exact.insert(url.to_string(), cs);
    });
}

/// The URLs of a site at the canister host that answer as `serve` does
/// for a sub-path: "" is the root, at `/site/<repo>/`, and at the bare
/// `/site/<repo>` too unless the root is a blob of the bundle, which the
/// bare URL redirects from (`site::serve_bare`).
fn urls(repo: &str, sub: &str, moves: bool) -> Vec<String> {
    match (sub.is_empty(), moves) {
        (true, true) => vec![format!("/site/{repo}/")],
        (true, false) => vec![format!("/site/{repo}"), format!("/site/{repo}/")],
        (false, _) => vec![format!("/site/{repo}/{sub}")],
    }
}

/// The URL of a site's sub-path at its own domain: the root is `/`.
fn domain_url(sub: &str) -> String {
    format!("/{sub}")
}

/// Everything a site's entries are made from, as text to compare: its
/// config (the root and the domains), the commit it serves or why it
/// serves none, whether a site host has its domains, and the caps. The
/// objects under the commit are named by their content and cannot
/// change. A site whose entries were made from the same has the same
/// entries, so a change that leaves this as it was is not one
/// (`site_changed`). Kept on the heap with the entries: after an upgrade
/// there are neither, and the rebuild makes both.
fn made_from(repo: &str) -> String {
    let Some(cfg) = site::get_config(repo) else { return "no site".to_string() };
    let serves = match site::served_commit(repo) {
        Ok(commit) => crate::store::oid_hex(&commit),
        Err(why) => format!("nothing: {why}"),
    };
    let (cap, cross_cap, domain_cap) = STATE.with(|s| {
        let s = s.borrow();
        (s.cap, s.cross_cap, s.domain_cap)
    });
    format!("{} {serves} hosted={} caps={cap},{cross_cap},{domain_cap}", serde_json::to_string(&cfg).unwrap_or_default(), site::hosted(repo))
}

/// Whether the site had entries or is a site now. Its pages are certified
/// as far as the message's budget goes (`Meter::change`), and the rest in
/// the steps a rebuild takes (`step`), with no entry until then
/// (`begin`): as the site in hand, or, when another site is, among those
/// that wait. Until 2026-12 a change took what it
/// took, in the message of the push or the call that made it: a site of
/// large pages, each hashed again once the body cache had started over
/// (`BODY_CACHE`), took that message past its instructions, and the trap
/// undid the push's ref with it, every time (an audit low).
fn site_entries(repo: &str) -> bool {
    let from = made_from(repo);
    let (entries, more) = STATE.with(|s| {
        let s = &mut *s.borrow_mut();
        let had = clear(s, repo);
        let (has, work) = begin(s, repo);
        // Made, or being made in the steps that follow, from this.
        s.made.insert(repo.to_string(), from);
        let mut more = false;
        if let Some(mut work) = work {
            if advance(s, &mut work, &Meter::change()) {
                finish(s, work);
            } else {
                more = true;
                if s.work.is_none() {
                    s.work = Some(work);
                } else {
                    let undomained = site::get_config(repo).is_none_or(|c| site::domains_here(repo, &c).is_empty());
                    s.pending.insert((undomained, work.repo));
                }
            }
        }
        (had || has, more)
    });
    if more {
        arm();
    }
    entries
}

/// Out with the old: every exact URL of the site, its wildcard, and its
/// domains' entries, and its place in a rebuild. Whether it had any.
fn clear(s: &mut State, repo: &str) -> bool {
    let wild = HttpCertificationPath::wildcard(format!("/site/{repo}"));
    s.made.remove(repo);
    s.pending.remove(&(false, repo.to_string()));
    s.pending.remove(&(true, repo.to_string()));
    if s.work.as_ref().is_some_and(|w| w.repo == repo) {
        s.work = None;
    }
    // The root and the rest are two walks: in key order another repo's
    // root can sit between them (`/site/web-2` before `/site/web/`).
    let root = format!("/site/{repo}");
    let under = format!("{root}/");
    let mut old: Vec<String> = s.exact.range(under.clone()..).map(|(k, _)| k.clone()).take_while(|k| k.starts_with(&under)).collect();
    old.push(root);
    let mut had = false;
    for url in old {
        if let Some(chunks) = s.chunks.remove(&url) {
            for cs in &chunks {
                delete_all(&exact_path(&url), cs);
            }
        }
        if let Some(cs) = s.exact.remove(&url) {
            delete_all(&HttpCertificationPath::exact(url), &cs);
            had = true;
        }
    }
    if let Some(cs) = s.sites.remove(repo) {
        delete_all(&wild, &cs);
        had = true;
    }
    if let Some(d) = s.domains.remove(repo) {
        had = true;
        unmake(&d);
    }
    had
}

/// Out of the tree with a site's entries at its domains.
fn unmake(d: &Domain) {
    for ((_, _, path), c) in &d.exact {
        delete(&exact_path(path), c);
    }
    for ((_, _, path), cs) in &d.chunks {
        for c in cs {
            delete(&exact_path(path), c);
        }
    }
    for c in d.miss.values() {
        delete(&HttpCertificationPath::wildcard(""), c);
    }
}

/// In with the new, for a site `clear` left with nothing: the walk of
/// its bundle, whose pages `advance` certifies and `finish` closes.
/// Until then the site has no entry at the canister host, not even its
/// 404 at its wildcard, which would be no answer for a page not yet
/// reached: the verifying gateway refuses such a page, which the raw
/// host serves. Whether it is a site, whose answers may be the shadows'
/// too (`between`); no work for a repo with no site (the `/site`
/// wildcard answers for it) and for a site past the cap, which has no
/// entry at the canister host. At its domains, a site of more pages than
/// they are certified for (`fits`, `SITE_FILE_CAP` and
/// `DOMAIN_ENTRY_CAP`) has its one 404 there at once (`refuse`), and no
/// page.
fn begin(s: &mut State, repo: &str) -> (bool, Option<Work>) {
    let Some(cfg) = site::get_config(repo) else {
        return (false, None);
    };
    let bundle = site::bundle(repo, s.cap).ok();
    let mut hosts = site::domains_here(repo, &cfg);
    let at_domains = bundle.as_ref().is_some_and(|b| fits(s, b.pages.len(), hosts.len()));
    if !hosts.is_empty() {
        if at_domains {
            // Its pages are found there as they are made.
            s.domains.insert(repo.to_string(), Domain::default());
        } else {
            refuse(s, repo, &hosts);
            hosts.clear();
        }
    }
    let Some(bundle) = bundle else {
        return (true, None);
    };
    (true, Some(Work { repo: repo.to_string(), bundle, next: 0, hosts, extra: 0, over: false }))
}

/// Whether a site of `pages` URLs is certified at `hosts` domains: each
/// URL is an entry for each of them and each method, and a change of the
/// site makes them all again in its message (`DOMAIN_ENTRY_CAP`).
fn fits(s: &State, pages: usize, hosts: usize) -> bool {
    pages.saturating_mul(hosts).saturating_mul(METHODS.len()) <= s.domain_cap
}

/// Whether `repo`'s site, as it serves now, is certified at `hosts`
/// domains: one walk of its bundle. Site.rs `set_domains` refuses a list
/// that adds a domain to a site past it.
pub fn fits_at_domains(repo: &str, hosts: usize) -> bool {
    let cap = STATE.with(|s| s.borrow().cap);
    site::bundle(repo, cap).is_ok_and(|b| STATE.with(|s| fits(&s.borrow(), b.pages.len(), hosts)))
}

/// A site too large to be certified at its domains, as `begin` found
/// it: there it has no page and one 404, `site::too_large`, for every
/// path, which its domains answer with (`too_large_at_domains`, site.rs
/// `serve_at_domain`). The 404 is the domain's miss, at the root
/// wildcard, and its crosses are made from it (`crosses`), as any
/// domain's are.
fn refuse(s: &mut State, repo: &str, hosts: &[String]) {
    let mut res = site::too_large(repo);
    set_expression(&mut res, full_text());
    let mut d = Domain { too_large: true, ..Domain::default() };
    for host in hosts {
        for method in METHODS {
            let Some(c) = certify_full(method, "/", host, &res, None) else { continue };
            insert(&HttpCertificationPath::wildcard(""), &c);
            d.miss.insert((host.clone(), method.to_string()), c);
        }
    }
    s.domains.insert(repo.to_string(), d);
}

/// Whether `repo`'s domains answer with `site::too_large` at every path,
/// as they are certified (`refuse`). Until a rebuild reaches the site,
/// and while a change of it is part-way, they answer with its pages,
/// which have no entry yet: the gateway refuses them meanwhile.
pub fn too_large_at_domains(repo: &str) -> bool {
    STATE.with(|s| s.borrow().domains.get(repo).is_some_and(|d| d.too_large))
}

/// Certify the pages of a site from where the work stands, until they
/// are all in or the meter is spent after one. Whether they are all in,
/// or the site is past the cap (`Work::over`).
///
/// A page answered in chunks (site.rs `CHUNK`) has an entry for each
/// chunk, host and method, at its path: the first, the answer to a
/// request without `Range`, in the full form as any page's, and each
/// next in the chunk form, with the request's `Range` in its hash. Each
/// chunk counts as a page against the caps, so a site whose chunks take
/// it past them is found out here, part-way through its pages: past
/// `SITE_FILE_CAP` its entries go and it has none (`over`), as a site of
/// that many pages has none; past `DOMAIN_ENTRY_CAP` its entries at its
/// domains go and it answers `site::too_large` there (`refuse`), as a
/// site of that many pages does.
fn advance(s: &mut State, work: &mut Work, meter: &Meter) -> bool {
    let repo = &work.repo;
    while let Some(page) = work.bundle.pages.get(work.next) {
        work.next += 1;
        let sub = &page.sub;
        let (all, blob) = work.bundle.answers(repo, page);
        let chunked = all.len() > 1;
        work.extra += all.len() - 1;
        let count = work.bundle.pages.len().saturating_add(work.extra);
        if count > s.cap {
            over(s, work);
            return true;
        }
        if !work.hosts.is_empty() && !fits(s, count, work.hosts.len()) {
            if let Some(d) = s.domains.remove(repo) {
                unmake(&d);
            }
            refuse(s, repo, &work.hosts);
            work.hosts.clear();
        }
        let moves = sub.is_empty() && blob.is_some();
        if moves {
            let url = format!("/site/{repo}");
            let cs = certify_here(site::sandboxed(site::to_root(repo)), None);
            insert_all(&HttpCertificationPath::exact(url.clone()), &cs);
            s.exact.insert(url, cs);
        }
        let path = domain_url(sub);
        for (i, mut res) in all.into_iter().enumerate() {
            let hash = blob.map(|oid| body_hash(s, &oid, chunked.then_some(i), &res.body));
            let start = i * site::CHUNK;
            // The canister host's answer is sandboxed (site.rs
            // `SITE_SANDBOX`); a domain's, at the site's own origin, is not.
            let here = site::sandboxed(res.clone());
            let cs = if i == 0 { certify_here(here, hash) } else { certify_here_chunk(here, hash, start) };
            if cs.is_empty() {
                continue;
            }
            for url in urls(repo, sub, moves) {
                insert_all(&exact_path(&url), &cs);
                if i == 0 {
                    s.exact.insert(url, cs.clone());
                } else {
                    s.chunks.entry(url).or_default().push(cs.clone());
                }
            }
            // At a domain, no entry for a file where a canister answers
            // for itself (`ic_git_serve::host::reserved`): the domains
            // file is this canister's own answer on every host
            // (`domains_entry`), and `/.well-known/ic-git-site` is where a
            // verifier reads which repo and commit a site host serves,
            // which no site's file says. Until 2026-12 a site's file at
            // either had a leaf at the path for its domain's Host, which
            // a replica that lies could show there in place of the
            // canister's. Under `/site/<repo>/` the file is a page as any
            // other: nothing of the canister's is answered there.
            if work.hosts.is_empty() || ic_git_serve::host::reserved(sub) {
                continue;
            }
            set_expression(&mut res, if i == 0 { full_text() } else { chunk_text() });
            for host in &work.hosts {
                for method in METHODS {
                    let c = if i == 0 {
                        certify_full(method, &path, host, &res, hash)
                    } else {
                        certify_chunk(method, &path, host, start, &res, hash)
                    };
                    let Some(c) = c else { continue };
                    insert(&exact_path(&path), &c);
                    let Some(d) = s.domains.get_mut(repo) else { continue };
                    let key = (host.clone(), method.to_string(), path.clone());
                    if i == 0 {
                        d.exact.insert(key, c);
                    } else {
                        d.chunks.entry(key).or_default().push(c);
                    }
                }
            }
        }
        meter.page();
        if meter.spent() && work.next < work.bundle.pages.len() {
            return false;
        }
    }
    true
}

/// A site its chunks took past `SITE_FILE_CAP`, part-way through its
/// pages: out with what was made, and at its domains the one 404 that
/// says so (`refuse`), as `begin` does for a site of that many pages.
fn over(s: &mut State, work: &mut Work) {
    clear(s, &work.repo);
    let hosts = site::get_config(&work.repo).map(|c| site::domains_here(&work.repo, &c)).unwrap_or_default();
    if !hosts.is_empty() {
        refuse(s, &work.repo, &hosts);
    }
    work.hosts.clear();
    work.over = true;
}

/// Every page of the site has its entries: the 404 for the rest takes
/// the wildcard's place, and at its domains the root's.
fn finish(s: &mut State, work: Work) {
    if work.over {
        return;
    }
    let repo = &work.repo;
    let wild = wildcard_path(&format!("/site/{repo}"));
    let mut miss = site::miss(repo);
    // The miss may be the site's fallback page (site.rs `FALLBACK_PAGE`),
    // of up to `site::MAX_BODY`: hashed once for all its entries.
    let hash: Option<[u8; 32]> = Some(Sha256::digest(&miss.body).into());
    let cs = certify_here(site::sandboxed(miss.clone()), hash);
    if let Some(old) = s.sites.insert(repo.to_string(), cs.clone()) {
        delete_all(&wild, &old);
    }
    insert_all(&wild, &cs);
    if !work.hosts.is_empty() {
        set_expression(&mut miss, full_text());
        for host in &work.hosts {
            for method in METHODS {
                let Some(c) = certify_full(method, "/", host, &miss, hash) else { continue };
                insert(&HttpCertificationPath::wildcard(""), &c);
                if let Some(d) = s.domains.get_mut(repo) {
                    d.miss.insert((host.clone(), method.to_string()), c);
                }
            }
        }
    }
}

/// What the canister host answers at a path a domain's site has, so
/// that the path keeps an entry for both hosts: its index at `/`, a site
/// under `/site/`, or its 404. `None` where the canisters' routers answer
/// with something this module cannot certify ahead: the API, the feeds
/// (`/feed`, `/feed/<repo>`: the authority's, which this host had until the cut), and the git protocol
/// (`/<repo>.git/...`), whose answers depend on the request or the
/// moment. Those have no entry anywhere, and the verifying gateway
/// refuses them at every path: they are read at the raw host.
fn canister_host_answer(path: &str) -> Option<HttpResponse> {
    if path == "/" {
        return Some(site::index_response());
    }
    if path.starts_with("/api/") || path == "/feed" || path.starts_with("/feed/") || path.contains(".git/") {
        return None;
    }
    if let Some(res) = site::serve_url(path) {
        return Some(res);
    }
    Some(site::not_found())
}

/// The paths the domains' sites have, between them.
fn domain_paths(s: &State) -> BTreeSet<String> {
    s.domains.values().flat_map(|d| d.exact.keys().map(|(_, _, p)| p.clone())).collect()
}

/// Recompute what each host answers at the paths another holds: the
/// shadows and the crosses.
fn between(s: &mut State) {
    shadows(s);
    crosses(s);
}

/// Recompute the shadows: the canister host's answers at every path a
/// domain's site has and no exact entry covers, but at the routers' own
/// paths (`canister_host_answer`), whose answers have none. Only the
/// ones that changed are touched in the tree: there is one for every
/// path of every domain's site, and a change of one site is not a change
/// of the others'.
///
/// A site's own entries are made before this runs (`site_entries`,
/// `step`), over a shadow of the same path where there was one, and its
/// entries are taken out (`clear`) before this runs too: so a shadow and
/// an exact entry of one path meet only here, on the shadow's way out.
fn shadows(s: &mut State) {
    let mut want = BTreeMap::new();
    // Most shadows are one answer at many paths (the canister's 404, a
    // site's miss), and a certification covers no path: each answer is
    // certified once, for every path it is given at.
    let mut made: Vec<(HttpResponse, Certs)> = Vec::new();
    for path in domain_paths(s) {
        // The domains file is answered on every host, with its own entry.
        if path == DOMAINS_URL || s.exact.contains_key(&path) {
            continue;
        }
        let Some(res) = canister_host_answer(&path) else { continue };
        let same = |r: &HttpResponse| r.status_code == res.status_code && r.headers == res.headers && r.body == res.body;
        let cs = match made.iter().find(|(r, _)| same(r)) {
            Some((_, cs)) => cs.clone(),
            None => {
                let cs = certify_here(res.clone(), None);
                made.push((res, cs.clone()));
                cs
            }
        };
        want.insert(path, cs);
    }
    let had = std::mem::replace(&mut s.shadow, want);
    for (path, cs) in &had {
        // A site's own entry may have taken the shadow's place since,
        // and be the very same leaves: under `/site/<repo>/` the shadow
        // is what the site serves there, which is what the site is
        // certified with once it has entries (its turn in a rebuild, or
        // back under the cap). Those leaves are the site's now.
        if s.shadow.get(path) != Some(cs) && s.exact.get(path) != Some(cs) {
            delete_all(&exact_path(path), cs);
        }
    }
    for (path, cs) in &s.shadow {
        if had.get(path) != Some(cs) {
            insert_all(&exact_path(path), cs);
        }
    }
}

/// Recompute the crosses: each domain's 404, for its hosts and methods,
/// wherever another host has an entry more specific than the root
/// wildcard the 404 is at, and the domain has no page: at every path
/// another domain's site has and at the canister's index, `/`, and,
/// under `/site/`, at the wildcards over
/// the canister host's sites and at every URL of every site there, so
/// that a leaf keeps an entry for every host and the gateway finds the
/// 404 at the most specific path there is. The 404 is one certification
/// per host and method, whatever the path (the request hash covers the
/// method and the Host, not the path), so a cross is a tree entry and no
/// hash; only the entries that changed are touched.
///
/// They are counted before they are made, against one cap for the
/// canister, and kept by kind, each kind whole or not at all and none
/// without the one before it: the wildcards (every 404 times every site),
/// then the other domains' paths (every 404 times the paths it has no
/// page at), then the sites' URLs (every 404 times every URL). The count
/// of the last is its bound, as if no domain's site had a page at a
/// site's URL. So no tenant's domains or files make more of them than
/// the cap, whoever's they are, and the first to go is the least: a 404
/// at the very URL of a page at the canister host.
fn crosses(s: &mut State) {
    let mut paths = domain_paths(s);
    paths.insert("/".to_string());
    let wilds: Vec<String> =
        s.no_site.iter().map(|_| "/site".to_string()).chain(s.sites.keys().map(|repo| format!("/site/{repo}"))).collect();
    // The index is among the paths.
    let site_urls = || s.exact.keys().filter(|url| *url != "/");
    let misses: usize = s.domains.values().map(|d| d.miss.len()).sum();
    // A site's hosts and methods share its paths: its pages are its
    // entries over its 404s.
    let elsewhere = |d: &Domain| paths.len().saturating_sub(d.exact.len() / d.miss.len().max(1));
    let wild_n = misses.saturating_mul(wilds.len());
    let path_n = s.domains.values().fold(wild_n, |n, d| n.saturating_add(d.miss.len().saturating_mul(elsewhere(d))));
    let url_n = path_n.saturating_add(misses.saturating_mul(site_urls().count()));
    let (with_wilds, with_paths, with_urls) = (wild_n <= s.cross_cap, path_n <= s.cross_cap, url_n <= s.cross_cap);
    let mut want = Cross::new();
    let mut want_wild = Cross::new();
    for d in s.domains.values() {
        for ((host, method), c) in &d.miss {
            let mut at = |path: &String| {
                let key = (host.clone(), method.clone(), path.clone());
                if !d.exact.contains_key(&key) {
                    want.insert(key, *c);
                }
            };
            if with_paths {
                paths.iter().for_each(&mut at);
            }
            if with_urls {
                site_urls().for_each(&mut at);
            }
            if with_wilds {
                for prefix in &wilds {
                    want_wild.insert((host.clone(), method.clone(), prefix.clone()), *c);
                }
            }
        }
    }
    let had = std::mem::replace(&mut s.cross, want);
    retree(&had, &s.cross, exact_path);
    let had = std::mem::replace(&mut s.cross_wild, want_wild);
    retree(&had, &s.cross_wild, wildcard_path);
}

/// Move the tree from one set of crosses to another.
fn retree(had: &Cross, now: &Cross, path: fn(&str) -> HttpCertificationPath<'static>) {
    for (key, c) in had {
        if now.get(key) != Some(c) {
            delete(&path(&key.2), c);
        }
    }
    for (key, c) in now {
        if had.get(key) != Some(c) {
            insert(&path(&key.2), c);
        }
    }
}

/// The canister host's wildcards over a path, the most specific first:
/// `/site/<repo>` and `/site`, as the tree splits the path.
fn site_wildcards(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(rest) = path.strip_prefix("/site/") {
        let repo = rest.split('/').next().unwrap_or_default();
        if !repo.is_empty() {
            out.push(format!("/site/{repo}"));
        }
    }
    if path == "/site" || path.starts_with("/site/") {
        out.push("/site".to_string());
    }
    out
}

/// The entry that answers for a request. At a site's own domain: the
/// site's entry for the Host, the method and the path; else its 404 where
/// another host has an entry (a cross: the exact path, else under
/// `/site/` the most specific wildcard the canister host holds there);
/// else its 404 at the root wildcard; and none for a Host that is not
/// the domain as written, since the gateway hashes the header it was
/// sent, not the name it routes to, nor for a site the rebuild has not
/// reached. At the canister host, for a Host `here` names and the
/// method: the path's exact entry (a site's URL, the index, a shadow);
/// else the wildcard of its site; else, under `/site`, the no-site
/// wildcard; else the root wildcard, the canister's 404. Any other Host,
/// or none, has no entry. The domains file has one entry for every host.
/// There is no entry that declares no certification: what has no entry
/// of its own (the API, the git protocol, a site not yet certified) is
/// refused by the verifying gateway, at every host, rather than passed
/// unverified at all of them. A request for a chunk past the first
/// (`chunk`, site.rs `chunk_asked`) is answered by that chunk's entry at
/// a URL answered in chunks, for its Host and method; anywhere else its
/// `Range` is not read, and its entry is the path's as for any request.
fn lookup(path: &str, host: Option<&str>, method: &str, chunk: usize) -> Option<(HttpCertificationPath<'static>, HttpCertification, Kind)> {
    STATE.with(|s| {
        let s = s.borrow();
        // The domains file is answered on every host, the same.
        if path == DOMAINS_URL {
            if let Some(c) = s.domains_file {
                return Some((exact_path(path), c, Kind::Response));
            }
        }
        if let Some(repo) = site::repo_for_host(host) {
            let sent = host.unwrap_or_default();
            let name = site::host_name(sent);
            let d = s.domains.get(&repo).filter(|_| sent == name)?;
            let key = (name.clone(), method.to_string(), path.to_string());
            if let Some(c) = d.chunks.get(&key).and_then(|cs| cs.get(chunk.wrapping_sub(1))) {
                return Some((exact_path(path), *c, Kind::Chunk));
            }
            if let Some(c) = d.exact.get(&key).or_else(|| s.cross.get(&key)) {
                return Some((exact_path(path), *c, Kind::Full));
            }
            for prefix in site_wildcards(path) {
                if let Some(c) = s.cross_wild.get(&(name.clone(), method.to_string(), prefix.clone())) {
                    return Some((wildcard_path(&prefix), *c, Kind::Full));
                }
            }
            return d.miss.get(&(name, method.to_string())).map(|c| (HttpCertificationPath::wildcard(""), *c, Kind::Full));
        }
        // The canister host, as it is named (`here`): any other Host,
        // or none, has no entry, and the verifying gateway refuses what
        // it is served.
        let sent = host?;
        if !here().iter().any(|h| h == sent) {
            return None;
        }
        let key = (sent.to_string(), method.to_string());
        let at = |cs: &Certs| cs.get(&key).copied();
        if let Some(c) = s.chunks.get(path).and_then(|all| all.get(chunk.wrapping_sub(1))).and_then(at) {
            return Some((exact_path(path), c, Kind::Chunk));
        }
        if let Some(c) = s.exact.get(path).or_else(|| s.shadow.get(path)).and_then(at) {
            return Some((exact_path(path), c, Kind::Full));
        }
        if let Some((repo, _)) = site::site_path(path) {
            if let Some(c) = s.sites.get(repo).and_then(at) {
                return Some((HttpCertificationPath::wildcard(format!("/site/{repo}")), c, Kind::Full));
            }
            if let Some(c) = s.no_site.as_ref().and_then(at) {
                return Some((HttpCertificationPath::wildcard("/site"), c, Kind::Full));
            }
        }
        s.root.as_ref().and_then(at).map(|c| (HttpCertificationPath::wildcard(""), c, Kind::Full))
    })
}

/// The witness for a request: the expression path the header names, the
/// pruned tree, and what the entry covers. `None` where there is no
/// entry for it (`lookup`).
pub(crate) fn witness(path: &str, host: Option<&str>, method: &str, chunk: usize) -> Option<(Vec<String>, HashTree, Kind)> {
    let (entry_path, c, kind) = lookup(path, host, method, chunk)?;
    let entry = HttpCertificationTreeEntry::new(&entry_path, &c);
    let tree = TREE.with(|t| t.borrow().witness(&entry, path).ok())?;
    Some((entry_path.to_expr_path(), tree, kind))
}

/// The two headers the gateway reads, for the response the canister is
/// about to give to a request: the expression (replacing the one `serve`
/// put there when the entry found covers otherwise) and the certificate
/// with the witness. Only in a query with a certificate to give; an
/// update's answer is not verified. The witness is the entry's for the
/// request, which the gateway checks the response against: a response
/// that is not the one certified there (the API's, at the root
/// wildcard's 404) fails that check, and one with no entry at all gets
/// neither header, and fails it too. `range` is the request's `Range`
/// header, which names the chunk asked for (site.rs `chunk_asked`).
pub fn attach(url: &str, host: Option<&str>, method: &str, range: Option<&str>, res: &mut HttpResponse) {
    let Some(cert) = data_certificate() else { return };
    let path = ic_git_serve::request_path(url);
    let Some((expr_path, tree, kind)) = witness(&path, host, method, site::chunk_asked(range)) else { return };
    set_expression(res, kind.text());
    res.headers.push(certificate_header(&cert, &tree, &expr_path));
}

/// The IC's certificate over this canister's certified data, in a query.
/// Off the IC (tests) there is none.
fn data_certificate() -> Option<Vec<u8>> {
    #[cfg(target_arch = "wasm32")]
    {
        ic_cdk::api::data_certificate()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        None
    }
}

use ic_git_serve::cert::certificate_header;

#[cfg(test)]
pub(crate) fn set_cap_for_tests(cap: usize) {
    STATE.with(|s| s.borrow_mut().cap = cap);
}

#[cfg(test)]
fn set_cross_cap_for_tests(cap: usize) {
    STATE.with(|s| s.borrow_mut().cross_cap = cap);
}

#[cfg(test)]
fn set_domain_cap_for_tests(cap: usize) {
    STATE.with(|s| s.borrow_mut().domain_cap = cap);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The canister host, as the gateway names it (`here`, off the IC).
    const HERE: Option<&str> = Some("rrkah-fqaaa-aaaaa-aaaaq-cai.icp0.io");

    /// The canister host's certification of an answer, for a GET.
    fn here_cert(res: HttpResponse, hash: Option<[u8; 32]>) -> HttpCertification {
        certify_here(res, hash)[&(HERE.unwrap().to_string(), "GET".to_string())]
    }
    use crate::store::{self, ObjectType};
    use ic_certification::hash_tree::HashTreeNode;

    fn tree(entries: &[(&str, &str, &Oid)]) -> Oid {
        // In git's order, as a tree is read (`object::tree_entries`).
        let mut entries = entries.to_vec();
        entries.sort_by_key(|(mode, name, _)| format!("{name}{}", if *mode == "40000" { "/" } else { "" }));
        let mut t = Vec::new();
        for (mode, name, oid) in entries {
            t.extend_from_slice(format!("{mode} {name}\0").as_bytes());
            t.extend_from_slice(oid.as_slice());
        }
        store::put_object(ObjectType::Tree, &t)
    }

    fn commit(repo: &str, root: &Oid) -> Oid {
        let c = format!(
            "tree {}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\nmsg\n",
            store::oid_hex(root)
        );
        let oid = store::put_object(ObjectType::Commit, c.as_bytes());
        let branch = store::head_target(repo).unwrap();
        store::set_ref(repo, &branch, oid).unwrap();
        oid
    }

    /// A site: index.html, app/main.js, docs/index.html, docs/a.txt.
    fn site(repo: &str, index: &[u8]) -> Oid {
        let index = store::put_object(ObjectType::Blob, index);
        let js = store::put_object(ObjectType::Blob, b"console.log(1)");
        let a = store::put_object(ObjectType::Blob, b"a");
        let app = tree(&[("100644", "main.js", &js)]);
        let docs = tree(&[("100644", "a.txt", &a), ("100644", "index.html", &index)]);
        let root = tree(&[("40000", "app", &app), ("40000", "docs", &docs), ("100644", "index.html", &index)]);
        commit(repo, &root)
    }

    fn root() -> [u8; 32] {
        TREE.with(|t| t.borrow().root_hash())
    }

    /// The rebuild of one message: off the IC a step has no end unless a
    /// test sets one (`pages_a_step`).
    fn rebuild() {
        super::rebuild(IN_UPGRADE);
        assert_eq!(sites_to_certify(), 0);
    }

    fn pages_a_step(n: usize) {
        STEP_PAGES.with(|p| p.set(n));
    }

    fn pages_a_change(n: usize) {
        CHANGE_PAGES.with(|p| p.set(n));
    }

    /// Everything the tree holds: its leaves, each by the labels down to
    /// it, and the entries by what holds them. Not its root: two trees
    /// of the same leaves, entered in another order, are forked
    /// otherwise.
    fn held() -> (BTreeSet<Vec<String>>, Vec<String>) {
        fn leaves(t: &HashTreeNode<Vec<u8>>, at: &mut Vec<String>, out: &mut BTreeSet<Vec<String>>) {
            match t {
                HashTreeNode::Fork(f) => {
                    leaves(&f.0, at, out);
                    leaves(&f.1, at, out);
                }
                HashTreeNode::Labeled(label, sub) => {
                    at.push(hex::encode(label.as_bytes()));
                    leaves(sub, at, out);
                    at.pop();
                }
                HashTreeNode::Leaf(_) => {
                    out.insert(at.clone());
                }
                HashTreeNode::Empty() | HashTreeNode::Pruned(_) => {}
            }
        }
        let mut in_tree = BTreeSet::new();
        TREE.with(|t| leaves(t.borrow().as_hash_tree().as_ref(), &mut Vec::new(), &mut in_tree));
        STATE.with(|s| {
            let s = s.borrow();
            let domains: Vec<_> = s.domains.iter().map(|(r, d)| (r, &d.exact, &d.chunks, &d.miss)).collect();
            (in_tree, vec![format!("{:?}", s.exact), format!("{:?}", s.chunks), format!("{:?}", s.sites), format!("{domains:?}"), format!("{:?}", s.shadow), format!("{:?}", s.cross), format!("{:?}", s.cross_wild)])
        })
    }

    const SITE_URLS: [&str; 8] = ["", "/", "/index.html", "/app/main.js", "/docs", "/docs/", "/docs/a.txt", "/docs/index.html"];

    /// The witness for `path` at the canister host proves the tree's
    /// root, and names `expr`.
    fn proves(path: &str, expr: &[&str]) -> bool {
        proves_at(path, HERE, "GET", expr)
    }

    fn proves_at(path: &str, host: Option<&str>, method: &str, expr: &[&str]) -> bool {
        let (expr_path, tree, _) = witness(path, host, method, 0).expect("a witness");
        tree.digest() == root() && expr_path == expr
    }

    fn kind_at(path: &str, host: Option<&str>, method: &str) -> Kind {
        witness(path, host, method, 0).expect("a witness").2
    }

    /// The entry for a request that has one: every request at the
    /// canister host does.
    fn entry(path: &str, host: Option<&str>, method: &str) -> (HttpCertificationPath<'static>, HttpCertification, Kind) {
        lookup(path, host, method, 0).expect("an entry")
    }

    /// The canister's 404, at the root wildcard.
    fn root_404() -> HttpCertification {
        here_cert(site::not_found(), None)
    }

    /// The response the canister gives at `url` on its own host is the
    /// one certified there: its certification, recomputed, is the entry's.
    /// Where it is not, the verifying gateway refuses it.
    fn served_as_certified(url: &str) -> bool {
        let res = site::serve_url(url).expect("a site URL");
        let hash = Some(Sha256::digest(&res.body).into());
        let (_, c, _) = entry(url, HERE, "GET");
        here_cert(res, hash) == c
    }

    /// The response the canister gives for `sub` at a domain is the one
    /// certified there for that Host and method: the gateway recomputes
    /// the request hash from the request it forwarded.
    fn served_at_domain_as_certified(repo: &str, host: &str, method: &str, sub: &str) -> bool {
        let mut res = site::serve_at_domain(repo, sub);
        set_expression(&mut res, full_text());
        let path = domain_url(sub);
        let hash = Some(Sha256::digest(&res.body).into());
        let Some((_, c, kind)) = lookup(&path, Some(host), method, 0) else { return false };
        kind == Kind::Full && certify_full(method, &path, host, &res, hash) == Some(c)
    }

    /// A rebuild, or a change cut short, has the site still to certify.
    fn waits(repo: &str) -> bool {
        STATE.with(|s| {
            let s = s.borrow();
            s.pending.iter().any(|(_, r)| r == repo) || s.work.as_ref().is_some_and(|w| w.repo == repo)
        })
    }

    /// The tree holds no entry that declares no certification at any of
    /// `paths`, exactly or under them: taking one out changes nothing.
    fn declares_nothing(paths: &[&str]) -> bool {
        let before = root();
        let skip = HttpCertification::skip();
        for path in paths {
            delete(&HttpCertificationPath::exact(path.to_string()), &skip);
            delete(&HttpCertificationPath::wildcard(path.to_string()), &skip);
        }
        root() == before
    }

    /// Every site page on the canister's own host shares one origin with
    /// every other site's and with the canister's own pages, so each
    /// answer of the `/site` family carries the sandbox (site.rs
    /// `SITE_SANDBOX`), which gives the page an origin of its own: no
    /// tenant's script reaches another's page, storage or keys there. It
    /// is certified with the rest: an answer the header was taken from
    /// is not the one certified, so a gateway that checks refuses it. At
    /// a site's own domain the origin is the site's, and nothing is
    /// sandboxed. Until 2026-12 no answer carried it (audit 2026-12-05,
    /// H3b).
    #[test]
    fn site_pages_at_the_canister_host_are_sandboxed_and_certified_so() {
        let csp = |res: &HttpResponse| res.headers.iter().filter(|(k, _)| k == "Content-Security-Policy").map(|(_, v)| v.clone()).collect::<Vec<_>>();
        store::create_repo("box").unwrap();
        crate::mirror::ungated_for_tests("box");
        site("box", b"<h1>box</h1>");
        rebuild();
        // Before a config: the no-site 404, and /site itself.
        for url in ["/site/box/", "/site", "/site/"] {
            let res = site::serve_url(url).unwrap();
            assert_eq!(csp(&res), [site::SITE_SANDBOX], "{url}");
            assert!(served_as_certified(url), "{url}");
        }
        site::set_config("box", String::new()).unwrap();
        site::set_domains("box", vec!["box.example".into()], vec!["box.example".into()]).unwrap();
        // Pages, the bare redirect, and misses.
        for url in ["/site/box", "/site/box/", "/site/box/index.html", "/site/box/app/main.js", "/site/box/docs/", "/site/box/docs/a.txt", "/site/box/nope", "/site/box/app/"] {
            let res = site::serve_url(url).unwrap();
            assert_eq!(csp(&res), [site::SITE_SANDBOX], "{url}");
            assert!(served_as_certified(url), "{url}");
            // The header is part of what is certified: without it, the
            // answer is not the one the entry was made for.
            let mut bare = res.clone();
            bare.headers.retain(|(k, _)| k != "Content-Security-Policy");
            let hash = Some(Sha256::digest(&bare.body).into());
            let (_, c, kind) = entry(url, HERE, "GET");
            assert_eq!(kind, Kind::Full, "{url}");
            assert_ne!(here_cert(bare, hash), c, "{url}");
        }
        // At the site's own domain: its origin, no sandbox, certified for
        // the host as before.
        for sub in ["", "index.html", "app/main.js", "docs/", "nope"] {
            assert!(csp(&site::serve("box", sub)).is_empty(), "{sub:?}");
            if sub != "nope" {
                for method in METHODS {
                    assert!(served_at_domain_as_certified("box", "box.example", method, sub), "{method} {sub:?}");
                }
            }
        }
        // The canister host's answer at a path the domain's site has (a
        // shadow) is the sandboxed one too.
        let shadow = canister_host_answer("/site/box/docs/a.txt").unwrap();
        assert_eq!(csp(&shadow), [site::SITE_SANDBOX]);
        site::set_domains("box", vec![], vec![]).unwrap();
    }

    /// Every site answer says `X-Content-Type-Options: nosniff`, once, and
    /// its certificate covers it: a page, a chunk, the bare redirect, a
    /// miss and a refusal, at the canister host and at the site's domain,
    /// and the canister's own index, 404 and domains file beside them. An
    /// answer the header was taken from is not the one certified, so a
    /// gateway that checks refuses it. Until 2026-12 no answer here
    /// carried it (audit 2026-12-21, a low).
    #[test]
    fn every_site_answer_says_nosniff_and_is_certified_so() {
        let nosniff = |res: &HttpResponse| res.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("X-Content-Type-Options")).map(|(_, v)| v.clone()).collect::<Vec<_>>();
        let without = |res: &HttpResponse| {
            let mut bare = res.clone();
            bare.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("X-Content-Type-Options"));
            bare
        };
        for text in [cel_text(), full_text(), chunk_text()] {
            assert!(text.contains("\"X-Content-Type-Options\""), "{text}");
        }
        store::create_repo("sniff").unwrap();
        crate::mirror::ungated_for_tests("sniff");
        site("sniff", b"<h1>sniff</h1>");
        rebuild();
        // Before a config: the no-site 404, and /site itself.
        for url in ["/site/sniff/", "/site", "/site/"] {
            let res = site::serve_url(url).unwrap();
            assert_eq!(nosniff(&res), ["nosniff"], "{url}");
            assert!(served_as_certified(url), "{url}");
        }
        site::set_config("sniff", String::new()).unwrap();
        site::set_domains("sniff", vec!["sniff.example".into()], vec!["sniff.example".into()]).unwrap();
        // At the canister host: pages, the bare redirect (308), misses.
        for url in ["/site/sniff", "/site/sniff/", "/site/sniff/index.html", "/site/sniff/app/main.js", "/site/sniff/docs/", "/site/sniff/docs/a.txt", "/site/sniff/nope", "/site/sniff/app/"] {
            let res = site::serve_url(url).unwrap();
            assert_eq!(nosniff(&res), ["nosniff"], "{url}");
            assert!(served_as_certified(url), "{url}");
            let bare = without(&res);
            let hash = Some(Sha256::digest(&bare.body).into());
            let (_, c, _) = entry(url, HERE, "GET");
            assert_ne!(here_cert(bare, hash), c, "{url}");
        }
        assert_eq!(site::serve_url("/site/sniff").unwrap().status_code, 308);
        assert_eq!(site::serve_url("/site/sniff/nope").unwrap().status_code, 404);
        // At the site's own domain: pages and its miss, for each method.
        for sub in ["", "index.html", "app/main.js", "docs/", "nope"] {
            let res = site::serve_at_domain("sniff", sub);
            assert_eq!(nosniff(&res), ["nosniff"], "{sub:?}");
            if sub != "nope" {
                for method in METHODS {
                    assert!(served_at_domain_as_certified("sniff", "sniff.example", method, sub), "{method} {sub:?}");
                    let mut bare = without(&res);
                    set_expression(&mut bare, full_text());
                    let path = domain_url(sub);
                    let hash = Some(Sha256::digest(&bare.body).into());
                    let (_, c, _) = lookup(&path, Some("sniff.example"), method, 0).unwrap();
                    assert_ne!(certify_full(method, &path, "sniff.example", &bare, hash), Some(c), "{method} {sub:?}");
                }
            }
        }
        // The canister's own answers beside them, and a site's refusals.
        for res in [site::index_response(), site::not_found(), site::domains_response(), site::no_site(), site::miss("sniff"), site::too_large("sniff"), site::to_root("sniff")] {
            assert_eq!(nosniff(&res), ["nosniff"], "{}", String::from_utf8_lossy(&res.body));
        }
        assert_eq!(nosniff(&canister_host_answer("/site/sniff/docs/a.txt").unwrap()), ["nosniff"], "a shadow");
        site::set_domains("sniff", vec![], vec![]).unwrap();

        // Each chunk of a file past one answer, certified for its Range.
        big_site("sniffbig", "sniffbig.example");
        rebuild();
        for chunk in 0..3 {
            let at_here = site::serve_url_chunk("/site/sniffbig/app.js", chunk).unwrap();
            let at_domain = site::serve_at_domain_chunk("sniffbig", "app.js", chunk);
            assert_eq!((at_here.status_code, nosniff(&at_here)), (206, vec!["nosniff".to_string()]), "{chunk}");
            assert_eq!(nosniff(&at_domain), ["nosniff"], "{chunk}");
            for method in METHODS {
                assert!(chunk_certified("/site/sniffbig/app.js", HERE.unwrap(), method, chunk, &at_here), "{chunk} {method}");
                assert!(!chunk_certified("/site/sniffbig/app.js", HERE.unwrap(), method, chunk, &without(&at_here)), "{chunk} {method}");
                assert!(chunk_certified("/app.js", "sniffbig.example", method, chunk, &at_domain), "{chunk} {method}");
                assert!(!chunk_certified("/app.js", "sniffbig.example", method, chunk, &without(&at_domain)), "{chunk} {method}");
            }
        }
    }

    /// A site with a host of its own (site_hosts.rs) is served at its
    /// domains there. Here it has no entries at them, the domains file
    /// does not list them, a request at one is as at a domain no site
    /// holds, and a list may add a domain past what is certified here. The
    /// site still holds them: another site takes one only with its proof.
    /// Its host gone, they are served and certified here again.
    #[test]
    fn a_hosted_sites_domains_are_its_hosts() {
        store::create_repo("hosted").unwrap();
        crate::mirror::ungated_for_tests("hosted");
        site("hosted", b"<h1>h</h1>");
        rebuild();
        site::set_config("hosted", String::new()).unwrap();
        site::set_domains("hosted", vec!["hosted.example".into()], vec!["hosted.example".into()]).unwrap();
        assert!(served_at_domain_as_certified("hosted", "hosted.example", "GET", ""));
        assert!(site::domains_file().contains("hosted.example\n"));

        crate::site_hosts::record_for_tests("hosted", candid::Principal::anonymous());
        crate::site_hosts::hosting_changed("hosted");
        assert!(STATE.with(|s| !s.borrow().domains.contains_key("hosted")), "no entries at its domains here");
        assert!(!site::domains_file().contains("hosted.example"));
        assert_eq!(certify(&site::domains_response(), None), Some(entry("/.well-known/ic-domains", HERE, "GET").1), "the file as it is now");
        assert_eq!(site::host_of(Some("hosted.example")), site::HostOf::Unheld);
        assert_eq!(site::get_config("hosted").unwrap().domains, ["hosted.example"], "still the site's");
        assert!(served_as_certified("/site/hosted/"), "its pages at the canister host stay");

        // Past what this canister certifies at domains: the host does.
        set_domain_cap_for_tests(1);
        site::set_domains("hosted", vec!["hosted.example".into(), "www.hosted.example".into()], vec!["www.hosted.example".into()]).unwrap();
        assert!(STATE.with(|s| !s.borrow().domains.contains_key("hosted")));
        set_domain_cap_for_tests(DOMAIN_ENTRY_CAP);

        // Held still: another site takes one only with its proof.
        store::create_repo("taker").unwrap();
        site::set_config("taker", String::new()).unwrap();
        assert!(site::set_domains("taker", vec!["hosted.example".into()], vec![]).unwrap_err().contains("held by hosted"));

        crate::site_hosts::forget_for_tests("hosted");
        crate::site_hosts::hosting_changed("hosted");
        assert!(site::domains_file().contains("hosted.example\nwww.hosted.example\n"));
        assert_eq!(site::host_of(Some("hosted.example")), site::HostOf::Site("hosted".into()));
        for domain in ["hosted.example", "www.hosted.example"] {
            assert!(served_at_domain_as_certified("hosted", domain, "GET", ""), "{domain}");
        }
        site::set_domains("hosted", vec![], vec![]).unwrap();
    }

    /// A change that leaves a site as it was makes nothing again: a push
    /// to a branch it does not serve reads no object and leaves the
    /// tree as it is. A push to the branch it serves, and a change of
    /// its root, are changes, and are certified as before.
    #[test]
    fn a_change_that_leaves_a_site_as_it_was_makes_nothing_again() {
        store::create_repo("same").unwrap();
        crate::mirror::ungated_for_tests("same");
        let first = site("same", b"<h1>one</h1>");
        rebuild();
        site::set_config("same", String::new()).unwrap();
        assert!(served_as_certified("/site/same/index.html"));
        let (certified, read) = (root(), store::loaded_for_tests());
        store::set_ref("same", "refs/heads/topic", first).unwrap();
        site::advance("same");
        site::advance("same");
        assert_eq!((root(), store::loaded_for_tests()), (certified, read), "nothing made, nothing read");

        site("same", b"<h1>two</h1>");
        site::advance("same");
        let two = root();
        assert_ne!(two, certified, "the served branch moved");
        assert!(served_as_certified("/site/same/index.html"));
        site::set_config("same", "docs".into()).unwrap();
        assert_ne!(root(), two, "the root changed");
        assert!(served_as_certified("/site/same/a.txt"));
        // A rebuild forgets what the entries were made from with the
        // entries, and makes both.
        rebuild();
        assert!(served_as_certified("/site/same/a.txt"));
        let (certified, read) = (root(), store::loaded_for_tests());
        site::advance("same");
        site::advance("same");
        assert!(store::loaded_for_tests() >= read);
        let read = store::loaded_for_tests();
        site::advance("same");
        assert_eq!((root(), store::loaded_for_tests()), (certified, read));
    }

    #[test]
    fn a_site_is_certified_url_by_url_and_nothing_is_declared() {
        store::create_repo("web").unwrap();
        crate::mirror::ungated_for_tests("web");
        site("web", b"<h1>one</h1>");
        rebuild();
        // No site yet: the no-site 404, under /site.
        assert!(proves("/site/web/", &["http_expr", "site", "<*>"]));
        site::set_config("web", String::new()).unwrap();
        let before = root();
        for url in ["/site/web", "/site/web/", "/site/web/index.html", "/site/web/app/main.js", "/site/web/docs", "/site/web/docs/", "/site/web/docs/a.txt", "/site/web/docs/index.html"] {
            let expr: Vec<&str> = std::iter::once("http_expr").chain(url.split('/').skip(1)).chain(["<$>"]).collect();
            assert!(proves(url, &expr), "{url}");
            assert!(served_as_certified(url), "{url}");
        }
        // The bare URL is the redirect to the root, certified as one.
        let bare = site::serve_url("/site/web").unwrap();
        assert_eq!(bare.status_code, 308);
        assert!(bare.headers.iter().any(|(k, v)| k == "Location" && v == "/site/web/"));
        // A directory without an index, a slash after a file, an empty
        // component: misses, certified as the site's one miss.
        for url in ["/site/web/app", "/site/web/app/", "/site/web/index.html/", "/site/web/app//main.js", "/site/web/nope"] {
            assert!(proves(url, &["http_expr", "site", "web", "<*>"]), "{url}");
            assert!(served_as_certified(url), "{url}");
            assert_eq!(site::serve("web", url.strip_prefix("/site/web/").unwrap_or("")).status_code, 404, "{url}");
        }
        // `/site/web//`: the empty path after the repo is a miss too.
        assert_eq!(site::serve("web", "/").status_code, 404);
        // Another repo: the no-site 404. The index and the domains file:
        // certified. Everything else: the canister's 404, at the root
        // wildcard, which the API's answers and the git protocol's are
        // not, so the verifying gateway refuses them; none is declared
        // uncertified, which would pass anything there at every host.
        assert!(proves("/site/other/x", &["http_expr", "site", "<*>"]));
        assert!(proves("/site", &["http_expr", "site", "<*>"]));
        for path in ["/api/repos", "/web.git/info/refs", "/feed", "/nope"] {
            assert!(proves(path, &["http_expr", "<*>"]), "{path}");
            assert_eq!(entry(path, HERE, "GET"), (HttpCertificationPath::wildcard(""), root_404(), Kind::Full), "{path}");
        }
        assert!(declares_nothing(&["", "/", "/api/repos", "/web.git/info/refs", "/site/web"]));
        assert!(proves("/", &["http_expr", "", "<$>"]));
        assert_eq!(here_cert(site::index_response(), None), entry("/", HERE, "GET").1);
        assert!(proves("/.well-known/ic-domains", &["http_expr", ".well-known", "ic-domains", "<$>"]));
        assert_eq!(certify(&site::domains_response(), None), Some(entry("/.well-known/ic-domains", HERE, "GET").1));

        // A push moves the tip: the root changes, the new page is certified.
        site("web", b"<h1>two</h1>");
        site::advance("web");
        assert_ne!(root(), before);
        assert!(served_as_certified("/site/web/index.html"));
        assert_eq!(site::serve("web", "").body, b"<h1>two</h1>");
        // Past the cap, the site has no entry: the verifying gateway
        // refuses its pages, which the raw host serves.
        set_cap_for_tests(3);
        site_changed("web");
        assert!(!served_as_certified("/site/web/index.html"));
        assert!(proves("/site/web/index.html", &["http_expr", "site", "<*>"]));
        assert!(declares_nothing(&["", "/site/web", "/site/web/index.html"]));
        set_cap_for_tests(SITE_FILE_CAP);
        // Serving off: the no-site 404 again, and nothing of the site left.
        site::clear_config_for_tests("web");
        site_changed("web");
        assert!(proves("/site/web/index.html", &["http_expr", "site", "<*>"]));
        assert!(STATE.with(|s| s.borrow().exact.keys().all(|k| !k.starts_with("/site/web"))));
    }

    /// A pushed tree that names a directory at paths that double is past
    /// the walk's bounds: the push that serves it, and the rebuild after an
    /// upgrade, end with the site uncertified, as past the cap, rather
    /// than walking it in their message (which trapped every upgrade);
    /// the other sites are certified as ever.
    #[test]
    fn a_site_past_the_walk_bounds_is_refused_and_the_rebuild_ends() {
        for repo in ["web", "bomb"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            site::set_config(repo, String::new()).unwrap();
        }
        rebuild();
        site("web", b"<h1>web</h1>");
        let index = store::put_object(ObjectType::Blob, b"<h1>bomb</h1>");
        let mut doubled = store::put_object(ObjectType::Tree, b"");
        for _ in 0..40 {
            doubled = tree(&[("40000", "a", &doubled), ("40000", "b", &doubled)]);
        }
        commit("bomb", &tree(&[("100644", "index.html", &index), ("40000", "d", &doubled)]));
        site_changed("bomb");
        assert!(!served_as_certified("/site/bomb/index.html"));
        rebuild();
        assert!(!served_as_certified("/site/bomb/index.html"));
        assert!(proves("/site/bomb/index.html", &["http_expr", "site", "<*>"]));
        assert!(served_as_certified("/site/web/index.html"));
    }

    #[test]
    fn a_site_whose_name_sorts_between_another_and_its_pages_leaves_that_site_whole() {
        for repo in ["web", "web-2"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            site(repo, b"<h1>one</h1>");
        }
        rebuild();
        site::set_config("web", String::new()).unwrap();
        site::set_config("web-2", String::new()).unwrap();
        // `web` loses its docs: a commit with the root index only.
        let index = store::put_object(ObjectType::Blob, b"<h1>two</h1>");
        let root = tree(&[("100644", "index.html", &index)]);
        commit("web", &root);
        site::advance("web");
        // Nothing stale under /site/web/, and web-2 is as it was.
        assert!(proves("/site/web/docs/a.txt", &["http_expr", "site", "web", "<*>"]));
        assert!(served_as_certified("/site/web/docs/a.txt"));
        assert!(served_as_certified("/site/web/index.html"));
        assert!(served_as_certified("/site/web-2/docs/a.txt"));
        assert!(served_as_certified("/site/web-2"));
        let keys: Vec<String> = STATE.with(|s| s.borrow().exact.keys().filter(|k| k.starts_with("/site/web/")).cloned().collect());
        assert_eq!(keys, ["/site/web/", "/site/web/index.html"]);
    }

    #[test]
    fn a_site_at_its_domains_is_certified_by_host_and_the_canister_host_keeps_its_paths() {
        for repo in ["web", "other"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            site(repo, format!("<h1>{repo}</h1>").as_bytes());
            site::set_config(repo, String::new()).unwrap();
        }
        rebuild();
        // Before any domain: the index at / is certified, at the canister
        // host's own leaf.
        assert!(proves("/", &["http_expr", "", "<$>"]));
        site::set_domains("web", vec!["app.example".into(), "www.app.example".into()], vec!["app.example".into(), "www.app.example".into()]).unwrap();
        site::set_domains("other", vec!["other.example".into()], vec!["other.example".into()]).unwrap();
        // Each URL of each site, for each of its hosts and both methods,
        // as the gateway would recompute it from the forwarded request.
        for (repo, host) in [("web", "app.example"), ("web", "www.app.example"), ("other", "other.example")] {
            for sub in ["", "index.html", "app/main.js", "docs", "docs/", "docs/a.txt"] {
                for method in METHODS {
                    assert!(served_at_domain_as_certified(repo, host, method, sub), "{repo} {host} {method} {sub:?}");
                }
            }
            let expr: Vec<&str> = vec!["http_expr", "docs", "a.txt", "<$>"];
            assert!(proves_at("/docs/a.txt", Some(host), "GET", &expr), "{host}");
            assert!(proves_at("/", Some(host), "HEAD", &["http_expr", "", "<$>"]), "{host}");
            // The site's 404 for the rest, at the root wildcard, for this
            // host.
            assert!(proves_at("/nope", Some(host), "GET", &["http_expr", "<*>"]), "{host}");
            assert_eq!(kind_at("/nope", Some(host), "GET"), Kind::Full);
            // A Host spelled otherwise is routed to the site all the same,
            // and gets no entry made for the domain as written: the gateway
            // would hash the header it sent and find another.
            for sent in [format!("{host}:443"), host.to_uppercase(), format!("{host}.")] {
                assert_eq!(site::repo_for_host(Some(&sent)).as_deref(), Some(repo), "{sent}");
                for path in ["/", "/docs/a.txt", "/nope"] {
                    assert!(lookup(path, Some(&sent), "GET", 0).is_none(), "{sent} {path}");
                }
            }
        }
        // The two sites' roots are told apart by the Host: different leaves.
        let (_, web, _) = entry("/", Some("app.example"), "GET");
        let (_, other, _) = entry("/", Some("other.example"), "GET");
        assert_ne!(web, other);
        // A host that is nobody's domain and not the canister's own has
        // no entry: what is served there is refused.
        assert!(lookup("/", Some("nobody.example"), "GET", 0).is_none());
        assert_eq!(kind_at("/", HERE, "GET"), Kind::Full);
        // The canister host keeps every path the domains took: its index
        // at /, certified beside the domains' roots; its 404 at their
        // pages; its own site at /site/web/index.html, as before.
        assert!(proves("/", &["http_expr", "", "<$>"]));
        assert_eq!(here_cert(site::index_response(), None), entry("/", HERE, "GET").1);
        assert!(proves("/index.html", &["http_expr", "index.html", "<$>"]));
        assert_eq!(here_cert(site::not_found(), None), entry("/index.html", HERE, "GET").1);
        assert!(proves("/site/web/index.html", &["http_expr", "site", "web", "index.html", "<$>"]));
        assert!(served_as_certified("/site/web/index.html"));
        // A new repo changes the index: recertified.
        let before = entry("/", HERE, "GET").1;
        store::create_repo("third").unwrap();
        repos_changed();
        assert_ne!(before, entry("/", HERE, "GET").1);
        assert_eq!(here_cert(site::index_response(), None), entry("/", HERE, "GET").1);
        // What the routers answer otherwise gets no shadow: a domain page
        // at /feed must not certify a 404 over a feed.
        for path in ["/feed", "/feed/web", "/web.git/info/refs"] {
            assert!(canister_host_answer(path).is_none(), "{path}");
        }
        // At a domain, a doubled slash is the miss the root wildcard holds
        // for the host, as /site/<repo>//x is at the canister host: served
        // and certified agree.
        let mut res = site::serve("web", site::domain_path("//index.html"));
        assert_eq!(res.status_code, 404);
        set_expression(&mut res, full_text());
        let (_, c, kind) = entry("//index.html", Some("app.example"), "GET");
        assert_eq!(kind, Kind::Full);
        assert_eq!(certify_full("GET", "/", "app.example", &res, None), Some(c));
        // The two sites had the same paths: nothing between them. `other`
        // loses its docs: at its domain, /docs/a.txt is now a path only
        // web's site has, an exact leaf above the root wildcard; its 404
        // is certified there for it (a cross), as served, both methods.
        assert!(STATE.with(|s| s.borrow().cross.keys().all(|(_, _, p)| p.starts_with("/site/"))));
        let index = store::put_object(ObjectType::Blob, b"<h1>other</h1>");
        let root = tree(&[("100644", "index.html", &index)]);
        commit("other", &root);
        site::advance("other");
        for method in METHODS {
            assert!(proves_at("/docs/a.txt", Some("other.example"), method, &["http_expr", "docs", "a.txt", "<$>"]), "{method}");
            assert!(served_at_domain_as_certified("other", "other.example", method, "docs/a.txt"), "{method}");
        }
        assert_eq!(site::serve("other", "docs/a.txt").status_code, 404);
        // The same 404 as at a path nobody has; web's page is as it was;
        // nothing crosses the other way, web having every path.
        assert_eq!(entry("/docs/a.txt", Some("other.example"), "GET").1, entry("/nope", Some("other.example"), "GET").1);
        assert!(proves_at("/nope", Some("other.example"), "GET", &["http_expr", "<*>"]));
        assert!(served_at_domain_as_certified("web", "app.example", "GET", "docs/a.txt"));
        assert!(STATE.with(|s| s.borrow().cross.keys().all(|(h, _, p)| h == "other.example" || p.starts_with("/site/"))));
        // Domains off: the entries, the shadows and the crosses go; the
        // index stays, the canister host's own.
        site::set_domains("web", vec![], vec![]).unwrap();
        site::set_domains("other", vec![], vec![]).unwrap();
        assert!(proves("/", &["http_expr", "", "<$>"]));
        assert!(proves("/index.html", &["http_expr", "<*>"]));
        assert!(STATE.with(|s| s.borrow().domains.is_empty() && s.borrow().shadow.is_empty() && s.borrow().cross.is_empty()));
        assert!(STATE.with(|s| s.borrow().cross_wild.is_empty()));
    }

    /// The gateway's rule for the path a certificate names (the HTTP
    /// gateway protocol, response verification v2): an exact path is the
    /// request's; a wildcard is a prefix of it, with the request's exact
    /// path and every longer wildcard shown absent by the witness.
    fn most_specific(path: &str, host: Option<&str>, method: &str) -> bool {
        use ic_certification::SubtreeLookupResult;
        let (expr, tree, _) = witness(path, host, method, 0).expect("a witness");
        if tree.digest() != root() {
            return false;
        }
        let mut req: Vec<String> = std::iter::once("http_expr".to_string()).chain(path.split('/').skip(1).map(str::to_string)).collect();
        let absent = |at: &[String], end: &str| {
            let at: Vec<&[u8]> = at.iter().map(|p| p.as_bytes()).chain([end.as_bytes()]).collect();
            matches!(tree.lookup_subtree(at), SubtreeLookupResult::Absent)
        };
        let Some((end, prefix)) = expr.split_last() else { return false };
        if end == "<$>" {
            // The entry itself, and not its absence: a witness for a leaf
            // the tree does not hold has the tree's root too.
            return prefix == req.as_slice() && !absent(&req, "<$>");
        }
        if end != "<*>" || !req.starts_with(prefix) || !absent(&req, "<$>") {
            return false;
        }
        while req.len() > prefix.len() {
            if !absent(&req, "<*>") {
                return false;
            }
            req.pop();
        }
        true
    }

    #[test]
    fn a_domains_404_under_site_is_certified_where_the_canister_host_holds_its_sites() {
        // `web` has a site and a domain, `other` a site, `bare` neither.
        for repo in ["web", "other", "bare"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
        }
        for repo in ["web", "other"] {
            site(repo, format!("<h1>{repo}</h1>").as_bytes());
            site::set_config(repo, String::new()).unwrap();
        }
        rebuild();
        site::set_domains("web", vec!["app.example".into()], vec!["app.example".into()]).unwrap();
        let host = Some("app.example");
        // The rule itself: the root wildcard's 404 is the most specific
        // entry at a path nobody has, and is not under /site, whatever
        // the canister says of it.
        assert!(most_specific("/nope", host, "GET"));
        let exact = |path: &str| -> Vec<String> {
            std::iter::once("http_expr").chain(path.split('/').skip(1)).chain(["<$>"]).map(str::to_string).collect()
        };
        let wild = |prefix: &[&str]| -> Vec<String> {
            std::iter::once("http_expr").chain(prefix.iter().copied()).chain(["<*>"]).map(str::to_string).collect()
        };
        let cases = [
            // The canister host's exact leaves: a site's URLs.
            ("/site/web", exact("/site/web")),
            ("/site/web/", exact("/site/web/")),
            ("/site/web/index.html", exact("/site/web/index.html")),
            ("/site/other/docs/a.txt", exact("/site/other/docs/a.txt")),
            // Its sites' wildcards.
            ("/site/web/nope", wild(&["site", "web"])),
            ("/site/web/app//main.js", wild(&["site", "web"])),
            ("/site/other/nope/deeper", wild(&["site", "other"])),
            // The no-site wildcard.
            ("/site", wild(&["site"])),
            ("/site/", wild(&["site"])),
            ("/site/bare/x", wild(&["site"])),
            ("/site//web/index.html", wild(&["site"])),
        ];
        for method in METHODS {
            let miss = entry("/nope", host, method).1;
            for (path, expr) in &cases {
                let (at, c, kind) = entry(path, host, method);
                assert_eq!(&at.to_expr_path(), expr, "{method} {path}");
                assert_eq!(kind, Kind::Full, "{method} {path}");
                // One 404, wherever it is certified, and it is what the
                // domain serves there.
                assert_eq!(c, miss, "{method} {path}");
                let mut res = site::serve("web", site::domain_path(path));
                assert_eq!(res.status_code, 404, "{method} {path}");
                set_expression(&mut res, full_text());
                assert_eq!(certify_full(method, path, "app.example", &res, None), Some(c), "{method} {path}");
                assert!(most_specific(path, host, method), "{method} {path}");
            }
        }
        // The canister host's answers at the same paths are as they were.
        for url in ["/site/web", "/site/web/index.html", "/site/other/docs/a.txt", "/site/web/nope"] {
            assert!(served_as_certified(url), "{url}");
            assert!(most_specific(url, HERE, "GET"), "{url}");
        }
        assert!(proves("/site/web/nope", &["http_expr", "site", "web", "<*>"]));
        // A doubled slash after /site names the empty repo there, as the
        // tree splits the path, and not the repo after it: the no-site 404,
        // which is what is served.
        for url in ["/site//web", "/site//web/", "/site//web/index.html", "/site//"] {
            assert_eq!(site::site_path(url).map(|(repo, _)| repo), Some(""), "{url}");
            assert!(served_as_certified(url), "{url}");
            assert!(most_specific(url, HERE, "GET"), "{url}");
            assert!(proves(url, &["http_expr", "site", "<*>"]), "{url}");
        }
        assert!(proves("/site/bare/x", &["http_expr", "site", "<*>"]));
        // A site that comes and goes takes its crosses with it.
        site::set_config("bare", String::new()).unwrap();
        assert_eq!(entry("/site/bare/x", host, "GET").0.to_expr_path(), wild(&["site", "bare"]));
        assert!(most_specific("/site/bare/x", host, "GET"));
        site::clear_config_for_tests("bare");
        site_changed("bare");
        assert_eq!(entry("/site/bare/x", host, "GET").0.to_expr_path(), wild(&["site"]));
        assert!(most_specific("/site/bare/x", host, "GET"));
        // A push to another site: its new page is crossed, its old one not.
        let index = store::put_object(ObjectType::Blob, b"<h1>other</h1>");
        let page = store::put_object(ObjectType::Blob, b"new");
        let root_tree = tree(&[("100644", "index.html", &index), ("100644", "new.txt", &page)]);
        commit("other", &root_tree);
        site::advance("other");
        assert_eq!(entry("/site/other/new.txt", host, "HEAD").0.to_expr_path(), exact("/site/other/new.txt"));
        assert!(most_specific("/site/other/new.txt", host, "HEAD"));
        assert_eq!(entry("/site/other/docs/a.txt", host, "GET").0.to_expr_path(), wild(&["site", "other"]));
        assert!(most_specific("/site/other/docs/a.txt", host, "GET"));
        // Past the cap the crosses at the sites' URLs are left out as a
        // whole and the wildcards kept (two 404s at three of them): the
        // 404 passes but at the very URL of a page at the canister host,
        // an exact leaf above the wildcard, where the gateway's rule
        // refuses it.
        set_cross_cap_for_tests(6);
        site_changed("web");
        assert!(STATE.with(|s| s.borrow().cross.is_empty() && !s.borrow().cross_wild.is_empty()));
        assert!(most_specific("/site/web/nope", host, "GET"));
        assert!(most_specific("/site/bare/x", host, "GET"));
        assert!(most_specific("/nope", host, "GET"));
        assert_eq!(entry("/site/web/index.html", host, "GET").0.to_expr_path(), wild(&["site", "web"]));
        assert!(!most_specific("/site/web/index.html", host, "GET"));
        set_cross_cap_for_tests(CROSS_CAP);
        site_changed("web");
        assert!(most_specific("/site/web/index.html", host, "GET"));
        // A push to a repo with no site recomputes nothing.
        let before = root();
        site_changed("bare");
        assert_eq!(root(), before);
        // Domains off: nothing of the domain is left under /site.
        site::set_domains("web", vec![], vec![]).unwrap();
        assert!(STATE.with(|s| s.borrow().cross.is_empty() && s.borrow().cross_wild.is_empty()));
        assert!(served_as_certified("/site/web/index.html"));
    }

    #[test]
    fn the_crosses_of_every_kind_are_under_one_cap_and_go_by_kind() {
        // Two sites, a domain each. `web` has seven paths, `other` three,
        // two of them web's too and one its own.
        for repo in ["web", "other"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            site::set_config(repo, String::new()).unwrap();
        }
        site("web", b"<h1>web</h1>");
        let index = store::put_object(ObjectType::Blob, b"<h1>other</h1>");
        let only = store::put_object(ObjectType::Blob, b"only");
        commit("other", &tree(&[("100644", "index.html", &index), ("100644", "only.txt", &only)]));
        rebuild();
        site::set_domains("web", vec!["app.example".into()], vec!["app.example".into()]).unwrap();
        site::set_domains("other", vec!["other.example".into()], vec!["other.example".into()]).unwrap();
        let (app, other) = (Some("app.example"), Some("other.example"));
        let counts = || STATE.with(|s| (s.borrow().cross_wild.len(), s.borrow().cross.len()));
        let at = |cap: usize| {
            set_cross_cap_for_tests(cap);
            site_changed("web");
            counts()
        };
        // Four 404s (two hosts, two methods). The wildcards: three, so 12.
        // The other's paths: one of the eight for web's two, five for
        // other's two, so 12. The sites' URLs: twelve, so 48.
        assert_eq!(counts(), (12, 60));
        let pages = || {
            served_at_domain_as_certified("web", "app.example", "GET", "docs/a.txt")
                && most_specific("/docs/a.txt", app, "GET")
                && served_at_domain_as_certified("other", "other.example", "HEAD", "only.txt")
                && most_specific("/only.txt", other, "HEAD")
                && most_specific("/nope", app, "GET")
                && served_as_certified("/site/web/index.html")
                && most_specific("/site/web/index.html", HERE, "GET")
        };
        // (a page of the other domain, a site's URL, under a site)
        let misses = || {
            (
                most_specific("/only.txt", app, "GET") && most_specific("/docs/a.txt", other, "GET"),
                most_specific("/site/web/index.html", app, "GET") && most_specific("/site/other/only.txt", other, "HEAD"),
                most_specific("/site/web/nope", app, "GET") && most_specific("/site/bare", other, "GET"),
            )
        };
        assert!(pages());
        assert_eq!(misses(), (true, true, true));
        // One short of them all: the sites' URLs go, as a whole.
        assert_eq!(at(72), (12, 60));
        assert_eq!(at(71), (12, 12));
        assert_eq!(misses(), (true, false, true));
        assert_eq!(at(24), (12, 12));
        // Then the other domains' paths.
        assert_eq!(at(23), (12, 0));
        assert_eq!(misses(), (false, false, true));
        assert_eq!(at(12), (12, 0));
        // Then the wildcards, and no page is the worse for any of it.
        assert_eq!(at(11), (0, 0));
        assert_eq!(misses(), (false, false, false));
        assert!(pages());
        // A push that brings the count over the cap takes a kind out: by
        // one more URL of `other`, six more crosses than 72.
        assert_eq!(at(72), (12, 60));
        let more = store::put_object(ObjectType::Blob, b"more");
        commit("other", &tree(&[("100644", "index.html", &index), ("100644", "more.txt", &more), ("100644", "only.txt", &only)]));
        site::advance("other");
        assert_eq!(counts(), (12, 14));
        assert!(pages());
        assert_eq!(at(CROSS_CAP), (12, 66));
        assert_eq!(misses(), (true, true, true));
    }

    /// A site of a script of three chunks (site.rs `CHUNK`), an index and
    /// a fallback page, at the root, with a domain.
    fn big_site(repo: &str, domain: &str) -> Vec<u8> {
        store::create_repo(repo).unwrap();
        crate::mirror::ungated_for_tests(repo);
        let bytes: Vec<u8> = (0..2 * site::CHUNK + 7).map(|i| (i % 251) as u8).collect();
        let big = store::put_object(ObjectType::Blob, &bytes);
        let index = store::put_object(ObjectType::Blob, b"<div id=root></div>");
        let root = tree(&[("100644", "200.html", &index), ("100644", "app.js", &big), ("100644", "index.html", &index)]);
        commit(repo, &root);
        site::set_config(repo, String::new()).unwrap();
        site::set_domains(repo, vec![domain.into()], vec![domain.into()]).unwrap();
        bytes
    }

    /// The gateway's request for a chunk, and the entry for it: whether
    /// the answer is the one certified there, as the gateway checks it,
    /// at the canister host (`url` from `/site`) or at a domain.
    fn chunk_certified(url: &str, host: &str, method: &str, chunk: usize, res: &HttpResponse) -> bool {
        let Some((at, c, kind)) = lookup(url, Some(host), method, chunk) else { return false };
        if at != exact_path(url) {
            return false;
        }
        let mut res = res.clone();
        let hash = Some(Sha256::digest(&res.body).into());
        if chunk == 0 {
            set_expression(&mut res, full_text());
            kind == Kind::Full && certify_full(method, url, host, &res, hash) == Some(c)
        } else {
            set_expression(&mut res, chunk_text());
            kind == Kind::Chunk && certify_chunk(method, url, host, chunk * site::CHUNK, &res, hash) == Some(c)
        }
    }

    /// A file past one answer is certified chunk by chunk, for each host
    /// and method: the first chunk with the path's own entry, each next
    /// one for the request with its `Range`, its `Content-Range` among
    /// what is certified. A chunk given for another's request, or with
    /// another's `Content-Range`, is not the one certified there. Each
    /// has its witness. A `Range` at a page answered whole is not read.
    #[test]
    fn a_file_past_one_answer_is_certified_chunk_by_chunk() {
        let bytes = big_site("big", "big.example");
        rebuild();
        let here = HERE.unwrap();
        let mut whole = Vec::new();
        for chunk in 0..3 {
            let range = format!("bytes={}-", chunk * site::CHUNK);
            let asked = site::chunk_asked((chunk > 0).then_some(range.as_str()));
            assert_eq!(asked, chunk);
            let at_here = site::serve_url_chunk("/site/big/app.js", asked).unwrap();
            let at_domain = site::serve_at_domain_chunk("big", "app.js", asked);
            assert_eq!(at_here.status_code, 206);
            whole.extend_from_slice(&at_domain.body);
            for method in METHODS {
                assert!(chunk_certified("/site/big/app.js", here, method, chunk, &at_here), "{chunk} {method}");
                assert!(chunk_certified("/app.js", "big.example", method, chunk, &at_domain), "{chunk} {method}");
                let (expr, tree, kind) = witness("/app.js", Some("big.example"), method, chunk).expect("a witness");
                assert_eq!((tree.digest(), expr.as_slice(), kind == Kind::Chunk), (root(), ["http_expr", "app.js", "<$>"].map(String::from).as_slice(), chunk > 0));
            }
        }
        assert_eq!(whole, bytes);
        // Another chunk's body, or its place, for chunk 2's request.
        let one = site::serve_url_chunk("/site/big/app.js", 1).unwrap();
        assert!(!chunk_certified("/site/big/app.js", here, "GET", 2, &one));
        let mut moved = site::serve_url_chunk("/site/big/app.js", 2).unwrap();
        for (k, v) in moved.headers.iter_mut() {
            if k == "Content-Range" {
                *v = format!("bytes {}-{}/{}", site::CHUNK, 2 * site::CHUNK + 6, bytes.len());
            }
        }
        assert!(!chunk_certified("/site/big/app.js", here, "GET", 2, &moved));
        // The canister host's chunk is not the domain's (the sandbox).
        let domain_two = site::serve_at_domain_chunk("big", "app.js", 2);
        assert!(!chunk_certified("/site/big/app.js", here, "GET", 2, &domain_two));
        // A Range at a page answered whole: the page's entry, for any.
        let index = site::serve_url("/site/big/index.html").unwrap();
        assert_eq!(lookup("/site/big/index.html", HERE, "GET", 1), lookup("/site/big/index.html", HERE, "GET", 0));
        assert!(chunk_certified("/site/big/index.html", here, "GET", 0, &index));
        // Entries for the file: 3 chunks x 2 methods at the canister host
        // (one host here) and at the domain; the chunks past the first
        // are kept apart from the path's own entry.
        STATE.with(|s| {
            let s = s.borrow();
            assert_eq!(s.chunks["/site/big/app.js"].iter().map(|cs| cs.len()).sum::<usize>(), 4);
            let d = &s.domains["big"];
            assert_eq!(d.chunks.values().map(|cs| cs.len()).sum::<usize>(), 4);
            assert_eq!(d.chunks.len(), 2);
        });
        // A change of the file takes its chunk entries with it: the tree
        // is the one a rebuild makes of the site that is left.
        let small = store::put_object(ObjectType::Blob, b"small");
        let index = store::put_object(ObjectType::Blob, b"<div id=root></div>");
        commit("big", &tree(&[("100644", "200.html", &index), ("100644", "app.js", &small), ("100644", "index.html", &index)]));
        site_changed("big");
        let changed = held();
        assert!(STATE.with(|s| s.borrow().chunks.is_empty() && s.borrow().domains["big"].chunks.is_empty()));
        rebuild();
        assert_eq!(held(), changed);
    }

    /// Each chunk counts as a page against the caps: a site whose chunks
    /// take it past `SITE_FILE_CAP` has no entries, as a site of that many
    /// pages has none, even when found out part-way through its pages in
    /// steps; past `DOMAIN_ENTRY_CAP`, it answers `site::too_large` at its
    /// domains and keeps its entries at the canister host.
    #[test]
    fn chunks_count_against_the_caps() {
        // Four pages (the bare root's two URLs are one) and two more
        // chunks: six.
        big_site("big", "big.example");
        set_cap_for_tests(5);
        pages_a_step(1);
        super::rebuild(IN_UPDATE);
        while step(IN_UPDATE) {}
        assert!(STATE.with(|s| s.borrow().exact.keys().all(|url| !url.starts_with("/site/big"))));
        assert!(STATE.with(|s| s.borrow().chunks.is_empty() && !s.borrow().sites.contains_key("big")));
        assert!(!served_as_certified("/site/big/index.html"));
        assert!(too_large_at_domains("big"));
        assert!(served_at_domain_as_certified("big", "big.example", "GET", "app.js"));
        assert!(lookup("/app.js", Some("big.example"), "GET", 1).is_some_and(|(_, _, k)| k == Kind::Full));
        // At six, it fits; the domain's entries are 6 x 1 x 2 = 12.
        set_cap_for_tests(6);
        set_domain_cap_for_tests(11);
        site_changed("big");
        while step(IN_UPDATE) {}
        assert!(served_as_certified("/site/big/index.html"));
        assert!(chunk_certified("/site/big/app.js", HERE.unwrap(), "GET", 2, &site::serve_url_chunk("/site/big/app.js", 2).unwrap()));
        assert!(too_large_at_domains("big"));
        assert!(STATE.with(|s| s.borrow().domains["big"].chunks.is_empty() && s.borrow().domains["big"].exact.is_empty()));
        set_domain_cap_for_tests(12);
        site_changed("big");
        while step(IN_UPDATE) {}
        assert!(!too_large_at_domains("big"));
        assert!(chunk_certified("/app.js", "big.example", "HEAD", 2, &site::serve_at_domain_chunk("big", "app.js", 2)));
    }

    /// A bundle's fallback page (site.rs `FALLBACK_PAGE`) is certified
    /// where its 404 was: at the site's wildcard at the canister host and
    /// at the root wildcard of each of its domains, with 200.
    #[test]
    fn a_fallback_page_is_certified_at_every_miss() {
        big_site("spa", "spa.example");
        rebuild();
        for url in ["/site/spa/deep/link", "/site/spa/x/y/", "/site/spa/nope.js"] {
            let res = site::serve_url(url).unwrap();
            assert_eq!((res.status_code, res.body.as_slice()), (200, b"<div id=root></div>".as_slice()), "{url}");
            assert!(served_as_certified(url), "{url}");
            assert!(proves(url, &["http_expr", "site", "spa", "<*>"]), "{url}");
        }
        for method in METHODS {
            for sub in ["deep/link", "x/y/", "nope.js"] {
                assert_eq!(site::serve_at_domain("spa", sub).status_code, 200);
                assert!(served_at_domain_as_certified("spa", "spa.example", method, sub), "{sub}");
            }
        }
    }

    /// Three sites of seven pages, one with a domain, rebuilt three pages
    /// a step: the one with the domain first; what a step has not
    /// reached has no entry, and the verifying gateway refuses it, and
    /// the rest is certified as served; every answer of the canister host
    /// has its witness after every step; and the end is the tree one
    /// message builds.
    #[test]
    fn a_rebuild_in_steps_ends_where_one_message_does() {
        for repo in ["a", "b", "c"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            site(repo, format!("<h1>{repo}</h1>").as_bytes());
            site::set_config(repo, String::new()).unwrap();
        }
        site::set_domains("b", vec!["b.example".into()], vec!["b.example".into()]).unwrap();
        rebuild();
        let whole = held();

        pages_a_step(3);
        super::rebuild(IN_UPDATE);
        assert_eq!(CHAIN.with(|c| c.get()), 1);
        // b is in hand, three pages in: the root, app/main.js, docs.
        assert_eq!(sites_to_certify(), 3);
        for (url, done) in [("/site/b", true), ("/site/b/", true), ("/site/b/app/main.js", true), ("/site/b/docs", true), ("/site/b/docs/", false), ("/site/b/index.html", false)] {
            assert!(most_specific(url, HERE, "GET"), "{url}");
            assert_eq!(served_as_certified(url), done, "{url}");
        }
        assert!(proves("/site/b/index.html", &["http_expr", "site", "<*>"]));
        assert!(served_at_domain_as_certified("b", "b.example", "GET", "app/main.js"));
        assert!(lookup("/index.html", Some("b.example"), "GET", 0).is_none());
        // a and c wait: no entry, not even a 404 of their own.
        assert!(!served_as_certified("/site/a/index.html"));
        assert!(proves("/site/c/", &["http_expr", "site", "<*>"]));
        assert!(declares_nothing(&["", "/site", "/site/a", "/site/b", "/site/c"]));

        let mut steps = 0;
        loop {
            let left = sites_to_certify();
            let more = step(IN_UPDATE);
            steps += 1;
            assert!(sites_to_certify() <= left);
            assert_eq!(more, sites_to_certify() > 0);
            // The canister host loses no path on the way: its sites', and
            // the paths the domain's pages are at.
            for repo in ["a", "b", "c"] {
                for sub in SITE_URLS {
                    let url = format!("/site/{repo}{sub}");
                    assert!(most_specific(&url, HERE, "GET"), "{url} after {steps} steps");
                    assert!(waits(repo) || served_as_certified(&url), "{url} after {steps} steps");
                }
            }
            for path in ["/", "/index.html", "/docs/a.txt", "/nope"] {
                assert!(most_specific(path, HERE, "GET"), "{path} after {steps} steps");
            }
            if !more {
                break;
            }
        }
        // 21 pages, three a step, three of them in the rebuild's message.
        assert_eq!(steps, 6);
        assert_eq!(held(), whole);
        for sub in ["", "index.html", "docs/", "docs/a.txt"] {
            assert!(served_at_domain_as_certified("b", "b.example", "HEAD", sub), "{sub}");
            assert!(most_specific(&domain_url(sub), Some("b.example"), "HEAD"), "{sub}");
        }
        assert!(most_specific("/nope", Some("b.example"), "GET") && most_specific("/site/a/index.html", Some("b.example"), "GET"));
        pages_a_step(usize::MAX);
    }

    /// Two sites with a domain each, and a rebuild that has reached one:
    /// the other's pages have no entry at its domain until its turn, and
    /// the verifying gateway refuses them there, as at the canister host.
    /// Until 2026-12 they were passed declared uncertified wherever the
    /// first site had no page.
    #[test]
    fn a_site_that_waits_is_refused_at_its_domain() {
        for repo in ["b", "c"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            site::set_config(repo, String::new()).unwrap();
        }
        let page = |b: &[u8]| store::put_object(ObjectType::Blob, b);
        commit("b", &tree(&[("100644", "index.html", &page(b"b"))]));
        commit("c", &tree(&[("100644", "index.html", &page(b"c")), ("100644", "own.txt", &page(b"own"))]));
        site::set_domains("b", vec!["b.example".into()], vec!["b.example".into()]).unwrap();
        site::set_domains("c", vec!["c.example".into()], vec!["c.example".into()]).unwrap();
        // b is two pages: the root and index.html.
        pages_a_step(2);
        super::rebuild(IN_UPDATE);
        assert_eq!(sites_to_certify(), 1);
        let c = Some("c.example");
        assert!(served_at_domain_as_certified("b", "b.example", "GET", "index.html"));
        for path in ["/", "/index.html", "/own.txt", "/nope"] {
            assert!(lookup(path, c, "GET", 0).is_none(), "{path}");
        }
        assert!(!served_at_domain_as_certified("c", "c.example", "GET", "own.txt"));
        // At the canister host its pages are refused too.
        assert!(!served_as_certified("/site/c/index.html"));
        assert!(most_specific("/site/c/index.html", HERE, "GET"));
        assert!(step(IN_UPDATE));
        assert!(!step(IN_UPDATE));
        for sub in ["", "index.html", "own.txt"] {
            assert!(served_at_domain_as_certified("c", "c.example", "GET", sub), "{sub}");
            assert!(most_specific(&domain_url(sub), c, "GET"), "{sub}");
        }
        pages_a_step(usize::MAX);
    }

    /// A domain's site with a page at another site's URL, `/site/b/...`:
    /// while b waits, the canister host's answer there is b's page, as a
    /// shadow; at b's turn its own entry is that same leaf, and stays in
    /// the tree when the shadow goes.
    #[test]
    fn a_shadow_at_a_waiting_sites_url_leaves_the_sites_entry_when_its_turn_comes() {
        for repo in ["a", "b"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            site::set_config(repo, String::new()).unwrap();
        }
        let page = store::put_object(ObjectType::Blob, b"<h1>b</h1>");
        let other = store::put_object(ObjectType::Blob, b"a's");
        commit("b", &tree(&[("100644", "index.html", &page)]));
        let b = tree(&[("100644", "index.html", &other)]);
        let site_dir = tree(&[("40000", "b", &b)]);
        commit("a", &tree(&[("100644", "index.html", &other), ("40000", "site", &site_dir)]));
        site::set_domains("a", vec!["a.example".into()], vec!["a.example".into()]).unwrap();
        rebuild();
        let whole = held();
        // a is five pages: the root, index.html, site/b, site/b/ and
        // site/b/index.html.
        pages_a_step(5);
        super::rebuild(IN_UPDATE);
        assert_eq!(sites_to_certify(), 1);
        // Every URL of b that a's site has a page at, the bare one too,
        // which the canister host answers with the redirect to b's root.
        for url in ["/site/b", "/site/b/", "/site/b/index.html"] {
            assert!(STATE.with(|s| s.borrow().shadow.contains_key(url)), "{url}");
            assert!(most_specific(url, HERE, "GET") && served_as_certified(url), "{url}");
        }
        assert!(!step(IN_UPDATE));
        assert!(STATE.with(|s| !s.borrow().shadow.contains_key("/site/b/index.html")));
        for url in ["/site/b", "/site/b/", "/site/b/index.html"] {
            assert!(most_specific(url, HERE, "GET") && served_as_certified(url), "{url}");
        }
        assert_eq!(held(), whole);
        // A change of the domain's site after it: the same.
        site_changed("a");
        assert_eq!(held(), whole);
        // And past the cap and back under it, where the shadow is all
        // the site has at the path for a while.
        set_cap_for_tests(0);
        site_changed("b");
        assert!(STATE.with(|s| s.borrow().shadow.contains_key("/site/b/index.html")));
        for url in ["/site/b", "/site/b/", "/site/b/index.html"] {
            assert!(served_as_certified(url), "{url}");
        }
        set_cap_for_tests(SITE_FILE_CAP);
        site_changed("b");
        assert_eq!(held(), whole);
        pages_a_step(usize::MAX);
    }

    /// A domain one site takes from another with its proof (site.rs
    /// `set_domains`) moves in the message that takes it: the taker's
    /// pages are certified there for the domain, the holder's entries at
    /// it go, and nothing else of the holder, or of any other site, is
    /// touched. The tree is then the one a rebuild of the sites as they
    /// are makes, with no entry left that passes the old site's page at
    /// the domain. The same while a rebuild has the holder in hand, and
    /// while the holder waits with pages a change of its own made there.
    #[test]
    fn a_domain_taken_moves_its_entries_in_the_message_that_takes_it() {
        for repo in ["a", "b", "c"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            site(repo, format!("<h1>{repo}</h1>").as_bytes());
            site::set_config(repo, String::new()).unwrap();
        }
        let names = |l: &[&str]| l.iter().map(|d| d.to_string()).collect::<Vec<_>>();
        site::set_domains("a", names(&["app.example", "www.app.example"]), names(&["app.example", "www.app.example"])).unwrap();
        site::set_domains("c", names(&["c.example"]), names(&["c.example"])).unwrap();
        rebuild();
        // Everything but b's entries and a's at app.example.
        let kept = || {
            STATE.with(|s| {
                let s = s.borrow();
                let a = s.domains.get("a").map(|d| {
                    let exact: Vec<_> = d.exact.iter().filter(|((h, _, _), _)| h != "app.example").collect();
                    let miss: Vec<_> = d.miss.iter().filter(|((h, _), _)| h != "app.example").collect();
                    format!("{exact:?} {miss:?}")
                });
                let c = s.domains.get("c").map(|d| format!("{:?} {:?}", d.exact, d.miss));
                let exact: Vec<_> = s.exact.iter().filter(|(url, _)| !url.starts_with("/site/b")).collect();
                let sites: Vec<_> = s.sites.iter().filter(|(repo, _)| *repo != "b").collect();
                format!("{a:?} {c:?} {exact:?} {sites:?}")
            })
        };
        let before = kept();
        site::set_domains("b", names(&["app.example"]), names(&["app.example"])).unwrap();
        assert_eq!(kept(), before, "the holder's other domain and its pages, and c, as they were");
        for sub in ["", "index.html", "docs/", "docs/a.txt"] {
            for method in METHODS {
                assert!(served_at_domain_as_certified("b", "app.example", method, sub), "{method} {sub:?}");
            }
            assert!(most_specific(&domain_url(sub), Some("app.example"), "GET"), "{sub:?}");
            assert!(served_at_domain_as_certified("a", "www.app.example", "GET", sub), "{sub:?}");
        }
        assert!(STATE.with(|s| s.borrow().domains["a"].exact.keys().all(|(h, _, _)| h == "www.app.example")));
        let moved = held();
        rebuild();
        assert_eq!(held(), moved, "nothing of a's is left at app.example");

        // A rebuild has a in hand, three pages in, its entries at
        // www.app.example among them; b takes the domain.
        pages_a_step(3);
        super::rebuild(IN_UPDATE);
        assert_eq!(STATE.with(|s| s.borrow().work.as_ref().map(|w| w.repo.clone())).as_deref(), Some("a"));
        assert!(STATE.with(|s| s.borrow().domains["a"].exact.keys().any(|(h, _, _)| h == "www.app.example")));
        site::set_domains("b", names(&["app.example", "www.app.example"]), names(&["www.app.example"])).unwrap();
        assert!(STATE.with(|s| !s.borrow().domains.contains_key("a")), "what a had made there is gone");
        assert!(STATE.with(|s| s.borrow().work.as_ref().is_some_and(|w| w.repo == "a" && w.hosts.is_empty())), "and its turn makes no more");
        for method in METHODS {
            assert!(served_at_domain_as_certified("b", "www.app.example", method, "index.html"), "{method}");
        }
        // c waits, with two pages a push of its own made at c.example; b
        // takes that domain too.
        pages_a_change(2);
        site("c", b"<h1>c, again</h1>");
        site::advance("c");
        assert!(STATE.with(|s| s.borrow().pending.iter().any(|(_, r)| r == "c")));
        assert!(STATE.with(|s| s.borrow().domains.get("c").is_some_and(|d| !d.exact.is_empty())));
        pages_a_change(usize::MAX);
        site::set_domains("b", names(&["app.example", "www.app.example", "c.example"]), names(&["c.example"])).unwrap();
        assert!(STATE.with(|s| !s.borrow().domains.contains_key("c")));
        while step(IN_UPDATE) {}
        assert_eq!(sites_to_certify(), 0);
        for host in ["app.example", "www.app.example", "c.example"] {
            assert!(served_at_domain_as_certified("b", host, "GET", "docs/a.txt"), "{host}");
        }
        let stepped = held();
        pages_a_step(usize::MAX);
        rebuild();
        assert_eq!(held(), stepped);
    }

    /// A change of a site is held to its message's budget (`IN_UPDATE`):
    /// a site too large to certify in one goes on in the rebuild's steps,
    /// its pages not yet reached refused meanwhile, and ends where one
    /// message's certification does. Until 2026-12 the change took what
    /// it took, in the message of the push: a site of large pages, each
    /// to be hashed again once the body cache was cleared at 20,000
    /// hashes, took the push past its instructions, and the trap undid
    /// the push's ref with it, every time (an audit low).
    #[test]
    fn a_change_of_a_site_goes_on_in_steps_past_its_budget() {
        store::create_repo("big").unwrap();
        crate::mirror::ungated_for_tests("big");
        site("big", b"<h1>big</h1>");
        site::set_config("big", String::new()).unwrap();
        site::set_domains("big", vec!["big.example".into()], vec!["big.example".into()]).unwrap();
        rebuild();
        site("big", b"<h1>big, again</h1>");
        pages_a_change(3);
        site::advance("big");
        // Three pages in: the root, app/main.js, docs.
        assert_eq!(sites_to_certify(), 1);
        assert_eq!(kind_at("/site/big/app/main.js", HERE, "GET"), Kind::Full);
        assert!(!served_as_certified("/site/big/index.html"));
        assert!(most_specific("/site/big/index.html", HERE, "GET"));
        while step(IN_UPDATE) {}
        assert_eq!(sites_to_certify(), 0);
        for sub in SITE_URLS {
            assert!(served_as_certified(&format!("/site/big{sub}")), "{sub}");
        }
        assert!(served_at_domain_as_certified("big", "big.example", "GET", "index.html"));
        let stepped = held();
        pages_a_change(usize::MAX);
        rebuild();
        assert_eq!(held(), stepped);
        // A change while a rebuild has another site in hand waits among
        // the sites that wait, and the rebuild reaches it.
        store::create_repo("other").unwrap();
        crate::mirror::ungated_for_tests("other");
        site("other", b"<h1>other</h1>");
        site::set_config("other", String::new()).unwrap();
        pages_a_step(3);
        super::rebuild(IN_UPDATE);
        assert_eq!(sites_to_certify(), 2);
        let in_hand = STATE.with(|s| s.borrow().work.as_ref().map(|w| w.repo.clone()));
        let changed = if in_hand.as_deref() == Some("big") { "other" } else { "big" };
        pages_a_change(2);
        site(changed, b"<h1>changed</h1>");
        site::advance(changed);
        assert!(STATE.with(|s| s.borrow().pending.iter().any(|(_, r)| r == changed)));
        while step(IN_UPDATE) {}
        assert_eq!(sites_to_certify(), 0);
        for sub in SITE_URLS {
            assert!(served_as_certified(&format!("/site/{changed}{sub}")), "{sub}");
        }
        pages_a_step(usize::MAX);
        pages_a_change(usize::MAX);
    }

    /// A site that changes while a rebuild has not reached it, or is
    /// part-way through it, is certified whole in the message of the
    /// change, and the rebuild goes on with the others.
    #[test]
    fn a_site_that_changes_during_a_rebuild_is_certified_at_once() {
        for repo in ["a", "b", "c"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            site(repo, format!("<h1>{repo}</h1>").as_bytes());
            site::set_config(repo, String::new()).unwrap();
        }
        let whole_site = |repo: &str| SITE_URLS.iter().all(|sub| served_as_certified(&format!("/site/{repo}{sub}"))) && served_as_certified(&format!("/site/{repo}/nope"));
        pages_a_step(3);
        super::rebuild(IN_UPDATE);
        // a is in hand, b and c wait.
        assert_eq!(sites_to_certify(), 3);
        assert!(!whole_site("a") && !whole_site("b"));
        // A push to the one in hand, and to one that waits.
        site("a", b"<h1>a, again</h1>");
        site::advance("a");
        assert!(whole_site("a"));
        assert_eq!(sites_to_certify(), 2);
        site("c", b"<h1>c, again</h1>");
        site::advance("c");
        assert!(whole_site("c"));
        assert_eq!(sites_to_certify(), 1);
        // A site gone while it waits is not a site when its turn comes:
        // the 404 of a repo with no site, under /site.
        store::create_repo("d").unwrap();
        repos_changed();
        STATE.with(|s| s.borrow_mut().pending.insert((true, "d".to_string())));
        while step(IN_UPDATE) {}
        assert!(whole_site("a") && whole_site("b") && whole_site("c"));
        assert!(proves("/site/d/", &["http_expr", "site", "<*>"]));
        // The same tree as one message's, of the sites as they are now.
        let stepped = held();
        pages_a_step(usize::MAX);
        rebuild();
        assert_eq!(held(), stepped);
    }

    /// The canister host's answers are certified for its own host and
    /// none other, the Host in the hash, as a domain's are: so what is
    /// certified there cannot be passed off at a site's domain, at a path
    /// both have (the index, a shadow) or under `/site/`, nor at a
    /// spelling of the canister host `here` does not name. Until 2026-12
    /// they covered the response alone, at any Host (audit 2026-12-05).
    #[test]
    fn the_canister_hosts_answers_are_certified_for_its_own_host_alone() {
        store::create_repo("web").unwrap();
        crate::mirror::ungated_for_tests("web");
        site("web", b"<h1>web</h1>");
        site::set_config("web", String::new()).unwrap();
        rebuild();
        site::set_domains("web", vec!["app.example".into()], vec!["app.example".into()]).unwrap();
        // Whether a certification is in the tree at a path: putting it in
        // changes none of the tree's leaves then.
        let in_tree = |path: &HttpCertificationPath, c: &HttpCertification| {
            let before = held().0;
            insert(path, c);
            let there = held().0 == before;
            if !there {
                delete(path, c);
            }
            there
        };
        let elsewhere = [format!("{TEST_ID}.icp1.io"), format!("{TEST_ID}.icp.net"), format!("x--{TEST_ID}.icp0.io"), format!("{TEST_ID}.icp0.io:443")];
        // The index, a shadow, a site's page, its miss, the no-site 404,
        // the canister's 404.
        for url in ["/", "/docs/a.txt", "/site/web/index.html", "/site/web/nope", "/site/none/", "/nope/x"] {
            let res = canister_host_answer(url).unwrap();
            let hash = Some(Sha256::digest(&res.body).into());
            let mut full = res.clone();
            set_expression(&mut full, full_text());
            let mut alone = res.clone();
            set_expression(&mut alone, Kind::Response.text());
            for method in METHODS {
                let (path, c, kind) = entry(url, HERE, method);
                assert_eq!(kind, Kind::Full, "{url}");
                assert_eq!(certify_full(method, url, HERE.unwrap(), &full, hash), Some(c), "{url}");
                assert!(in_tree(&path, &c), "{url}");
                // Not the response alone, at any Host.
                assert!(!in_tree(&path, &certify(&alone, hash).unwrap()), "{url}");
                // Not for the domain's Host.
                assert!(!in_tree(&path, &certify_full(method, url, "app.example", &full, hash).unwrap()), "{url}");
                // Nor for another spelling of the canister's own.
                for host in &elsewhere {
                    assert!(lookup(url, Some(host), method, 0).is_none(), "{host} {url}");
                    assert!(!in_tree(&path, &certify_full(method, url, host, &full, hash).unwrap()), "{host} {url}");
                }
            }
            assert!(lookup(url, None, "GET", 0).is_none(), "{url}");
        }
        // The domains file is the same answer on every host, and the one
        // entry that covers the response alone.
        for host in [HERE, Some("app.example"), Some(&elsewhere[0]), None] {
            assert_eq!(kind_at(DOMAINS_URL, host, "GET"), Kind::Response);
        }
        site::set_domains("web", vec![], vec![]).unwrap();
    }

    #[test]
    fn shadows_of_a_site_that_did_not_change_stay_in_the_tree_untouched() {
        for repo in ["web", "other"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            site(repo, format!("<h1>{repo}</h1>").as_bytes());
            site::set_config(repo, String::new()).unwrap();
        }
        rebuild();
        site::set_domains("web", vec!["app.example".into()], vec!["app.example".into()]).unwrap();
        let shadows = || STATE.with(|s| s.borrow().shadow.clone());
        let (before, held_before) = (shadows(), held());
        // Not at /: the index is the canister host's own exact entry.
        assert!(before.contains_key("/docs/a.txt") && !before.contains_key("/"));
        // A change of another site that changes none of them, and touches
        // none of their leaves in the tree.
        let at: BTreeSet<Vec<String>> = before.keys().map(|p| exact_path(p).to_expr_path()).collect();
        TOUCHED.with(|t| t.borrow_mut().clear());
        site_changed("other");
        assert!(TOUCHED.with(|t| t.borrow().iter().all(|p| !at.contains(p))));
        assert!(TOUCHED.with(|t| !t.borrow().is_empty()));
        assert_eq!(shadows(), before);
        assert_eq!(held(), held_before);
        // The index changes: its entry moves, the shadows stay, and each
        // is still what the canister host answers there.
        store::create_repo("third").unwrap();
        repos_changed();
        assert_eq!(shadows(), before);
        assert_eq!(here_cert(site::index_response(), None), entry("/", HERE, "GET").1);
        assert!(most_specific("/", HERE, "GET") && most_specific("/docs/a.txt", HERE, "GET"));
        assert!(served_at_domain_as_certified("web", "app.example", "GET", ""));
        // Domains off: every shadow leaves the tree.
        site::set_domains("web", vec![], vec![]).unwrap();
        assert!(shadows().is_empty());
        assert!(proves("/", &["http_expr", "", "<$>"]));
    }

    /// A domain's page at a path the routers answer (the API, a feed, the
    /// git protocol) is certified for the domain, and the canister host's
    /// answer there has no entry: the gateway refuses it, as it refuses
    /// those routes at every other path. Until 2026-12 it was declared
    /// uncertified at the page's own leaf, where a replica that lies
    /// could pass anything for the domain's page too.
    #[test]
    fn a_domain_page_at_a_route_of_the_canister_leaves_the_route_refused() {
        store::create_repo("web").unwrap();
        crate::mirror::ungated_for_tests("web");
        // A site with files where the routers answer: api/repos, feed,
        // web.git/info/refs.
        let blob = store::put_object(ObjectType::Blob, b"[]");
        let api = tree(&[("100644", "repos", &blob)]);
        let info = tree(&[("100644", "refs", &blob)]);
        let git = tree(&[("40000", "info", &info)]);
        let root_tree = tree(&[("40000", "api", &api), ("100644", "feed", &blob), ("100644", "index.html", &blob), ("40000", "web.git", &git)]);
        commit("web", &root_tree);
        site::set_config("web", String::new()).unwrap();
        rebuild();
        site::set_domains("web", vec!["app.example".into()], vec!["app.example".into()]).unwrap();
        for (path, sub) in [("/api/repos", "api/repos"), ("/feed", "feed"), ("/web.git/info/refs", "web.git/info/refs")] {
            // The domain's page is an exact leaf at the path.
            assert!(served_at_domain_as_certified("web", "app.example", "GET", sub), "{path}");
            // The canister host's answer there is the routers': no shadow,
            // and the root wildcard's 404, the one entry the canister host
            // has for the path, is not the most specific there.
            assert!(STATE.with(|s| !s.borrow().shadow.contains_key(path)), "{path}");
            assert_eq!(entry(path, HERE, "GET").1, root_404(), "{path}");
            assert!(!most_specific(path, HERE, "GET"), "{path}");
        }
        assert!(declares_nothing(&["", "/api/repos", "/feed", "/web.git/info/refs"]));
        // A route the site has no page at is under the root wildcard: the
        // canister's 404, which the route's answer is not.
        assert!(proves("/api/other", &["http_expr", "<*>"]));
        // Domains off: the pages go, and nothing is left at the leaves.
        site::set_domains("web", vec![], vec![]).unwrap();
        assert!(proves("/api/repos", &["http_expr", "<*>"]));
        assert!(STATE.with(|s| s.borrow().shadow.is_empty()));
    }

    /// A site's file where a canister answers for itself
    /// (`/.well-known/ic-domains`, `/.well-known/ic-git-site`) has no
    /// entry at the site's domains: the domains file there is the
    /// canister's alone, and the other path is the site's miss. Until
    /// 2026-12 the file had a leaf at each for the domain's Host (an
    /// audit medium, found at the site hosts). Under `/site/<repo>/` it
    /// is a page as any other.
    #[test]
    fn a_sites_file_has_no_entry_where_a_canister_answers_for_itself() {
        store::create_repo("web").unwrap();
        crate::mirror::ungated_for_tests("web");
        let index = store::put_object(ObjectType::Blob, b"<h1>web</h1>");
        let claim = store::put_object(ObjectType::Blob, br#"{"repo":"other","commit":"1111111111111111111111111111111111111111"}"#);
        let listed = store::put_object(ObjectType::Blob, b"victim.example\n");
        let known = tree(&[("100644", "ic-domains", &listed), ("100644", "ic-git-site", &claim), ("100644", "other.txt", &index)]);
        let root_tree = tree(&[("40000", ".well-known", &known), ("100644", "index.html", &index)]);
        commit("web", &root_tree);
        site::set_config("web", String::new()).unwrap();
        rebuild();
        site::set_domains("web", vec!["app.example".into()], vec!["app.example".into()]).unwrap();
        let in_tree = |path: &HttpCertificationPath, c: &HttpCertification| {
            let before = held().0;
            insert(path, c);
            let there = held().0 == before;
            if !there {
                delete(path, c);
            }
            there
        };
        // The file as `serve` answers it, certified as a domain's page is.
        let as_page = |sub: &str, method: &str| {
            let mut res = site::serve("web", sub);
            set_expression(&mut res, full_text());
            let hash = Some(Sha256::digest(&res.body).into());
            certify_full(method, &domain_url(sub), "app.example", &res, hash).unwrap()
        };
        for method in METHODS {
            // A page of the site beside them is certified at the domain.
            assert!(in_tree(&exact_path("/.well-known/other.txt"), &as_page(".well-known/other.txt", method)));
            assert!(served_at_domain_as_certified("web", "app.example", method, ".well-known/other.txt"));
            for sub in [".well-known/ic-domains", ".well-known/ic-git-site"] {
                assert!(!in_tree(&exact_path(&domain_url(sub)), &as_page(sub, method)), "{method} {sub}");
                assert!(STATE.with(|s| !s.borrow().domains["web"].exact.contains_key(&("app.example".to_string(), method.to_string(), domain_url(sub)))), "{sub}");
            }
            // What the domain answers at the other path is its miss, as
            // certified; the domains file is the canister's, on every host.
            assert!(served_at_domain_as_certified("web", "app.example", method, ".well-known/ic-git-site"));
            assert_eq!(site::serve_at_domain("web", ".well-known/ic-git-site").status_code, 404);
            assert_eq!(kind_at(DOMAINS_URL, Some("app.example"), method), Kind::Response);
        }
        assert_eq!(certify(&site::domains_response(), None), Some(entry(DOMAINS_URL, Some("app.example"), "GET").1));
        // What goes to a site host of the site: its pages but those two,
        // which the host answers itself (site_hosts.rs `pages`).
        let (_, sent) = crate::site_hosts::pages("web").unwrap().expect("a commit is served");
        let urls: Vec<&str> = sent.iter().map(|p| p.url.as_str()).collect();
        assert_eq!(urls, ["", ".well-known/other.txt", "index.html"]);
        // Under /site/web/ at the canister host the files are pages.
        assert!(served_as_certified("/site/web/.well-known/ic-git-site"));
        assert!(served_as_certified("/site/web/.well-known/ic-domains"));
        site::set_domains("web", vec![], vec![]).unwrap();
    }

    /// A site with more pages than are certified at its domains
    /// (`DOMAIN_ENTRY_CAP`, `SITE_FILE_CAP`) is not served there: a list
    /// that adds a domain to it is refused (site.rs `set_domains`), and a
    /// push that takes a site with domains past it leaves every path of
    /// every domain answering one 404 that says so, certified there, the
    /// crosses made from it as any domain's 404. At the canister host the
    /// site is as ever. Until 2026-12 such a site's domains were left
    /// declared uncertified.
    #[test]
    fn a_site_too_large_for_its_domains_answers_one_certified_404_there() {
        for repo in ["web", "other"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            site(repo, format!("<h1>{repo}</h1>").as_bytes());
            site::set_config(repo, String::new()).unwrap();
        }
        rebuild();
        site::set_domains("other", vec!["other.example".into()], vec!["other.example".into()]).unwrap();
        let names = |l: &[&str]| l.iter().map(|d| d.to_string()).collect::<Vec<_>>();
        // Seven pages, at one domain and two methods: 14 entries.
        set_domain_cap_for_tests(13);
        let refused = site::set_domains("web", names(&["web.example"]), names(&["web.example"])).unwrap_err();
        assert!(refused.contains("more pages than are certified"), "{refused}");
        assert!(site::get_config("web").unwrap().domains.is_empty());
        set_domain_cap_for_tests(14);
        site::set_domains("web", names(&["web.example"]), names(&["web.example"])).unwrap();
        assert!(!too_large_at_domains("web"));
        assert!(served_at_domain_as_certified("web", "web.example", "GET", "docs/a.txt"));
        // A push of an eighth page: past it.
        let index = store::put_object(ObjectType::Blob, b"<h1>web</h1>");
        let more = store::put_object(ObjectType::Blob, b"more");
        let js = store::put_object(ObjectType::Blob, b"console.log(1)");
        let a = store::put_object(ObjectType::Blob, b"a");
        let app = tree(&[("100644", "main.js", &js)]);
        let docs = tree(&[("100644", "a.txt", &a), ("100644", "index.html", &index)]);
        commit("web", &tree(&[("40000", "app", &app), ("40000", "docs", &docs), ("100644", "index.html", &index), ("100644", "more.txt", &more)]));
        site::advance("web");
        assert!(too_large_at_domains("web"));
        let host = Some("web.example");
        for sub in ["", "index.html", "more.txt", "docs/a.txt", "nope"] {
            let res = site::serve_at_domain("web", sub);
            assert_eq!(res.status_code, 404, "{sub:?}");
            assert_eq!(res.body, site::too_large("web").body, "{sub:?}");
            for method in METHODS {
                assert!(served_at_domain_as_certified("web", "web.example", method, sub), "{method} {sub:?}");
                assert!(most_specific(&domain_url(sub), host, method), "{method} {sub:?}");
            }
        }
        // Where another host has an entry: the canister's index, the
        // other domain's page, a site's URL and wildcard at the canister
        // host. One 404, certified at each.
        let miss = entry("/nope", host, "GET").1;
        for path in ["/", "/docs/a.txt", "/site/web/index.html", "/site/web/nope", "/site/bare"] {
            assert_eq!(entry(path, host, "GET").1, miss, "{path}");
            assert!(most_specific(path, host, "GET"), "{path}");
        }
        // The canister host and the other domain, as ever.
        assert!(served_as_certified("/site/web/more.txt") && served_as_certified("/site/web/docs/a.txt"));
        assert!(served_at_domain_as_certified("other", "other.example", "GET", "docs/a.txt"));
        assert!(most_specific("/more.txt", Some("other.example"), "GET"));
        assert!(declares_nothing(&["", "/", "/more.txt", "/site/web"]));
        // A rebuild makes the same tree.
        let changed = held();
        rebuild();
        assert_eq!(held(), changed);
        assert!(too_large_at_domains("web"));
        // A list that only gives domains up is taken; one that adds one
        // back is refused.
        site::set_domains("web", vec![], vec![]).unwrap();
        assert!(!too_large_at_domains("web"));
        assert!(site::set_domains("web", names(&["web.example"]), names(&["web.example"])).is_err());
        // Past the cap of files: refused at the canister host (no entry)
        // and too large at the domain.
        set_domain_cap_for_tests(DOMAIN_ENTRY_CAP);
        site::set_domains("web", names(&["web.example"]), names(&["web.example"])).unwrap();
        assert!(!too_large_at_domains("web"));
        set_cap_for_tests(3);
        site_changed("web");
        assert!(too_large_at_domains("web"));
        assert!(!served_as_certified("/site/web/index.html"));
        assert!(served_at_domain_as_certified("web", "web.example", "HEAD", "index.html"));
        assert!(most_specific("/", host, "HEAD"));
        set_cap_for_tests(SITE_FILE_CAP);
        site_changed("web");
        assert!(!too_large_at_domains("web"));
        assert!(served_at_domain_as_certified("web", "web.example", "GET", "more.txt"));
        site::set_domains("web", vec![], vec![]).unwrap();
        site::set_domains("other", vec![], vec![]).unwrap();
    }

    /// A site too large for its two domains, one of which another site
    /// takes with its proof, may fit the one it keeps: it is certified
    /// again in the rebuild's steps, its 404 there certified and served
    /// until then, and its pages there after, as a rebuild makes them.
    /// Nothing else would: its list is unchanged, and a call naming it
    /// again changes nothing.
    #[test]
    fn a_holder_too_large_for_its_domains_is_certified_again_when_one_is_taken() {
        for repo in ["web", "other"] {
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            site(repo, format!("<h1>{repo}</h1>").as_bytes());
            site::set_config(repo, String::new()).unwrap();
        }
        rebuild();
        let names = |l: &[&str]| l.iter().map(|d| d.to_string()).collect::<Vec<_>>();
        // Seven pages: 28 entries at two domains, 14 at one.
        set_domain_cap_for_tests(28);
        site::set_domains("web", names(&["a.example", "b.example"]), names(&["a.example", "b.example"])).unwrap();
        set_domain_cap_for_tests(20);
        site_changed("web");
        assert!(too_large_at_domains("web"));
        site::set_domains("other", names(&["b.example"]), names(&["b.example"])).unwrap();
        assert_eq!(site::get_config("web").unwrap().domains, ["a.example"]);
        assert!(served_at_domain_as_certified("other", "b.example", "GET", "docs/a.txt"));
        // web waits for its turn, with its 404 at a.example as before.
        assert!(waits("web"));
        assert!(too_large_at_domains("web"));
        assert!(served_at_domain_as_certified("web", "a.example", "GET", "docs/a.txt"));
        assert!(most_specific("/docs/a.txt", Some("a.example"), "GET"));
        while step(IN_UPDATE) {}
        assert!(!waits("web") && !too_large_at_domains("web"));
        for sub in ["", "index.html", "docs/a.txt"] {
            assert_eq!(site::serve_at_domain("web", sub).status_code, 200, "{sub:?}");
            for method in METHODS {
                assert!(served_at_domain_as_certified("web", "a.example", method, sub), "{method} {sub:?}");
                assert!(most_specific(&domain_url(sub), Some("a.example"), method), "{method} {sub:?}");
            }
        }
        let stepped = held();
        rebuild();
        assert_eq!(held(), stepped);
        // A holder that fits is left as it is: no turn of its own.
        site::set_domains("web", names(&["a.example", "c.example"]), names(&["c.example"])).unwrap_err();
        set_domain_cap_for_tests(DOMAIN_ENTRY_CAP);
        site::set_domains("web", names(&["a.example", "c.example"]), names(&["c.example"])).unwrap();
        site::set_domains("other", names(&["b.example", "c.example"]), names(&["c.example"])).unwrap();
        assert!(!waits("web"));
        assert!(served_at_domain_as_certified("web", "a.example", "HEAD", "index.html"));
        site::set_domains("web", vec![], vec![]).unwrap();
        site::set_domains("other", vec![], vec![]).unwrap();
    }

    /// The canister's index at `/` is the canister host's own entry, so a
    /// domain whose site has no page at its root has its 404 certified
    /// there (a cross), and an unheld domain's 404 is refused there, as at
    /// any path the canister host has an entry at.
    #[test]
    fn a_domain_without_a_root_page_has_its_404_at_the_index() {
        store::create_repo("bare").unwrap();
        crate::mirror::ungated_for_tests("bare");
        let page = store::put_object(ObjectType::Blob, b"only");
        commit("bare", &tree(&[("100644", "only.txt", &page)]));
        site::set_config("bare", String::new()).unwrap();
        rebuild();
        site::set_domains("bare", vec!["bare.example".into()], vec!["bare.example".into()]).unwrap();
        let host = Some("bare.example");
        assert_eq!(site::serve_at_domain("bare", "").status_code, 404);
        for method in METHODS {
            assert!(served_at_domain_as_certified("bare", "bare.example", method, ""), "{method}");
            assert!(most_specific("/", host, method), "{method}");
            assert!(served_at_domain_as_certified("bare", "bare.example", method, "only.txt"), "{method}");
        }
        assert!(STATE.with(|s| s.borrow().cross.contains_key(&("bare.example".to_string(), "GET".to_string(), "/".to_string()))));
        // An unheld domain has no entry, at the root wildcard or the
        // index's leaf: the canister's 404 is certified for its own host,
        // and what is served at the domain is refused.
        assert_eq!(site::host_of(Some("gone.example")), site::HostOf::Unheld);
        for path in ["/x", "/"] {
            assert!(lookup(path, Some("gone.example"), "GET", 0).is_none(), "{path}");
        }
        site::set_domains("bare", vec![], vec![]).unwrap();
        assert!(STATE.with(|s| s.borrow().cross.is_empty()));
    }
}
