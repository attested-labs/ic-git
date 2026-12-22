//! What a site host answers, and the certificate of each answer.
//!
//! One site, at the host's own origin: every URL of its bundle (the pages
//! the git canister's walk found, so the URLs are the git canister's own),
//! `/.well-known/ic-git-site`, `/.well-known/ic-domains` (the site's
//! domains, with or without a commit), and the site's one answer at every other
//! path (its `200.html`, or the 404), at the root wildcard. Nothing is
//! bound to a Host: every answer the tree holds is this site's, so a
//! replica that shows one at another of the host's names (a custom
//! domain) shows the site. A file past one answer is served in chunks,
//! each certified, as at the git canister (`ic_git_serve::CHUNK`): the
//! first at the URL's own entry, each next one with the request's `Range`
//! and method in its hash. No sandbox: the origin is the site's own. The
//! site's own headers come from its `_headers` (`ic_git_serve::headers`),
//! over the ones every answer has (`headers::DEFAULTS`), and every one of
//! them is certified.
//!
//! A commit is certified in a tree of its own, in steps of one message's
//! budget, and served once the tree is whole; until then the commit
//! before it is.

use crate::store::{self, Release};
use candid::Principal;
use ic_dev_kit_rs::http::HttpResponse;
use ic_git_serve::headers::{self, SITE_HOST_HEADERS};
use ic_git_serve::host::{reserved, Page, DOMAINS, WELL_KNOWN};
use ic_git_serve::{cert, chunk_asked, chunk_count, CHUNK, FALLBACK_PAGE, HEADERS_FILE, MAX_BODY};
use ic_http_certification::{
    DefaultFullCelExpression, DefaultResponseOnlyCelExpression, HttpCertification, HttpCertificationPath,
    HttpCertificationTree, HttpCertificationTreeEntry,
};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// What a build may spend of an upgrade's message (of its 300 billion).
pub const IN_UPGRADE: u64 = 100_000_000_000;
/// What a build may spend of an update's or a timer's message (of 40
/// billion): the rest is the page in hand and the switch.
pub const IN_UPDATE: u64 = 20_000_000_000;

fn cel() -> &'static DefaultResponseOnlyCelExpression<'static> {
    static CEL: OnceLock<DefaultResponseOnlyCelExpression<'static>> = OnceLock::new();
    CEL.get_or_init(|| cert::response_only(&SITE_HOST_HEADERS))
}

/// A chunk past the first: the request's `Range` (and method) in the hash.
fn chunk_cel() -> &'static DefaultFullCelExpression<'static> {
    static CEL: OnceLock<DefaultFullCelExpression<'static>> = OnceLock::new();
    CEL.get_or_init(|| cert::full(&["range"], &SITE_HOST_HEADERS))
}

fn cel_text() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| cel().to_string())
}

fn chunk_text() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| chunk_cel().to_string())
}

/// A commit as it is served: its pages by URL, its headers, its fallback.
pub struct Served {
    pub rel: Release,
    by_url: BTreeMap<String, usize>,
    rules: Vec<headers::Rule>,
    fallback: Option<usize>,
    git_canister: Option<Principal>,
}

impl Served {
    /// The commit, served, or why it cannot be: two pages at one URL, a
    /// blob not here, a `_headers` out of form. A page at a URL the host
    /// answers itself (`host::reserved`) is no page here: it is left out
    /// of what is served and of what is certified (`insert_page`), and
    /// the commit is taken without it, so a repo that carries such a file
    /// (an `ic-domains` from another host, say) still deploys.
    pub fn new(rel: Release, git_canister: Option<Principal>) -> Result<Served, String> {
        let mut by_url = BTreeMap::new();
        let mut rules = Vec::new();
        for (i, p) in rel.pages.iter().enumerate() {
            if reserved(&p.url) {
                continue;
            }
            if !store::has(&p.oid, p.size) {
                return Err(format!("blob {} of /{} is not here", hex::encode(&p.oid), p.url));
            }
            if p.url == HEADERS_FILE {
                if p.size as usize > headers::MAX_FILE {
                    return Err(format!("{HEADERS_FILE} is {} bytes, past the {} read", p.size, headers::MAX_FILE));
                }
                rules = headers::parse(&store::chunk(&p.oid, 0).unwrap_or_default())?;
                continue;
            }
            if by_url.insert(p.url.clone(), i).is_some() {
                return Err(format!("two pages at /{}", p.url));
            }
        }
        let fallback = by_url.get(FALLBACK_PAGE).copied().filter(|&i| {
            let p = &rel.pages[i];
            p.path.ends_with(FALLBACK_PAGE) && p.size as usize <= MAX_BODY
        });
        Ok(Served { rel, by_url, rules, fallback, git_canister })
    }

    /// The answer with chunk `chunk` of a page (`body` its bytes; empty
    /// when certifying, which takes the stored hash).
    fn page_answer(&self, page: &Page, chunk: usize, body: Vec<u8>) -> HttpResponse {
        let res = ic_git_serve::file_answer(&page.path, page.size as usize, chunk, body);
        let mut res = ic_git_serve::provenance(res, &self.rel.repo, &self.rel.commit, page.path.clone());
        headers::defaults(&mut res);
        headers::apply(&mut res, &headers::for_url(&self.rules, &format!("/{}", page.url)));
        cert::set_expression(&mut res, if chunk == 0 { cel_text() } else { chunk_text() });
        res
    }

    /// The site's answer at every path it has no page at: its fallback
    /// page, or the 404, with the headers of `/200.html` either way. It
    /// is one answer, certified once at the root wildcard for every path
    /// it is given at, so its headers cannot be those of the path asked:
    /// a rule for `/app/*` does not reach a deep link under `/app/` that
    /// is answered with the fallback. A site writes the headers its
    /// fallback needs under `/*` (docs/TENANCY.md, "Site hosts").
    fn miss(&self, with_body: bool) -> (HttpResponse, [u8; 32]) {
        if let Some(i) = self.fallback {
            let page = &self.rel.pages[i];
            let body = if with_body { store::chunk(&page.oid, 0).unwrap_or_default() } else { Vec::new() };
            return (self.page_answer(page, 0, body), stored_hash(page, 0));
        }
        let mut res = ic_git_serve::response(404, "text/plain", b"not found in site bundle\n".to_vec());
        headers::defaults(&mut res);
        headers::apply(&mut res, &headers::for_url(&self.rules, &format!("/{FALLBACK_PAGE}")));
        cert::set_expression(&mut res, cel_text());
        let hash = Sha256::digest(&res.body).into();
        (res, hash)
    }

    /// `/.well-known/ic-git-site`: what a verifier reads first.
    fn well_known(&self) -> HttpResponse {
        let body = serde_json::json!({
            "repo": self.rel.repo,
            "commit": self.rel.commit,
            "git_canister": self.git_canister.map(|p| p.to_text()),
        })
        .to_string();
        let mut res = ic_git_serve::response(200, "application/json", body.into_bytes());
        headers::defaults(&mut res);
        cert::set_expression(&mut res, cel_text());
        res
    }
}

/// The answer while no commit is served: before the first, and after
/// the git canister cleared the host (`clear`).
fn no_commit() -> HttpResponse {
    let mut res = ic_git_serve::response(404, "text/plain", b"this site host serves no commit\n".to_vec());
    headers::defaults(&mut res);
    cert::set_expression(&mut res, cel_text());
    res
}

/// `/.well-known/ic-domains`: the site's domains, a line each. The same
/// answer whatever is served, so a domain is registered before its
/// first commit is copied.
fn domains_answer() -> HttpResponse {
    domains_answer_of(&store::domains())
}

fn domains_answer_of(domains: &[String]) -> HttpResponse {
    let body = ic_git_serve::host::domains_file(domains);
    let mut res = ic_git_serve::response(200, "text/plain", body.into_bytes());
    headers::defaults(&mut res);
    cert::set_expression(&mut res, cel_text());
    res
}

fn stored_hash(page: &Page, chunk: usize) -> [u8; 32] {
    store::blob(&page.oid)
        .and_then(|b| b.hashes.get(chunk).and_then(|h| <[u8; 32]>::try_from(h.as_slice()).ok()))
        .unwrap_or([0; 32])
}

fn body_hash(res: &HttpResponse) -> [u8; 32] {
    Sha256::digest(&res.body).into()
}

fn entry<'a>(path: &'a HttpCertificationPath<'a>, c: &'a HttpCertification) -> HttpCertificationTreeEntry<'a> {
    HttpCertificationTreeEntry::new(path, c)
}

/// Every entry of a page: the URL's own, and one for each next chunk and
/// method. None for the headers file, which is not served, and none at a
/// URL the host answers itself (`host::reserved`): the only entries at
/// those are the host's own (`insert_fixed`).
fn insert_page(tree: &mut HttpCertificationTree, served: &Served, page: &Page) {
    if page.url == HEADERS_FILE || reserved(&page.url) {
        return;
    }
    let url = format!("/{}", page.url);
    let path = HttpCertificationPath::exact(url.clone());
    for i in 0..chunk_count(page.size as usize) {
        let res = served.page_answer(page, i, Vec::new());
        let hash = Some(stored_hash(page, i));
        if i == 0 {
            if let Some(c) = cert::certify_response(cel(), &res, hash) {
                tree.insert(&entry(&path, &c));
            }
            continue;
        }
        for method in cert::METHODS {
            let req = cert::request(method, &url, vec![cert::range_header(i * CHUNK)]);
            if let Some(c) = cert::certify_full(chunk_cel(), &req, &res, hash) {
                tree.insert(&entry(&path, &c));
            }
        }
    }
}

/// The entries every tree has: the answer at every other path, the
/// domains file, and, with a commit, `/.well-known/ic-git-site`.
fn insert_fixed(tree: &mut HttpCertificationTree, served: Option<&Served>) {
    insert_domains(tree);
    let wild = HttpCertificationPath::wildcard("");
    let (miss, hash) = match served {
        Some(s) => s.miss(false),
        None => {
            let res = no_commit();
            let hash = body_hash(&res);
            (res, hash)
        }
    };
    if let Some(c) = cert::certify_response(cel(), &miss, Some(hash)) {
        tree.insert(&entry(&wild, &c));
    }
    if let Some(s) = served {
        let res = s.well_known();
        if let Some(c) = cert::certify_response(cel(), &res, None) {
            tree.insert(&entry(&HttpCertificationPath::exact(WELL_KNOWN), &c));
        }
    }
}

fn domains_cert(domains: &[String]) -> Option<HttpCertification> {
    cert::certify_response(cel(), &domains_answer_of(domains), None)
}

fn insert_domains(tree: &mut HttpCertificationTree) {
    if let Some(c) = domains_cert(&store::domains()) {
        tree.insert(&entry(&HttpCertificationPath::exact(DOMAINS), &c));
    }
}

/// The domains changed from `old` (`set_domains`, which has saved the
/// new): the file's entry anew in the tree served. A build under way
/// makes its own at its end, from the domains kept then (`finish`).
pub fn domains_changed(old: &[String]) {
    let path = HttpCertificationPath::exact(DOMAINS);
    TREE.with(|t| {
        let mut t = t.borrow_mut();
        if let Some(c) = domains_cert(old) {
            t.delete(&entry(&path, &c));
        }
        insert_domains(&mut t);
    });
    publish();
}

/// Which commit a build certifies: the one served (after an upgrade,
/// whose heap starts empty) or the next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Target {
    Live,
    Next,
}

struct Build {
    target: Target,
    served: Served,
    tree: HttpCertificationTree,
    at: usize,
}

thread_local! {
    /// The tree of what is served, whose root is the certified data.
    static TREE: RefCell<HttpCertificationTree> = RefCell::new(HttpCertificationTree::default());
    static LIVE: RefCell<Option<Served>> = const { RefCell::new(None) };
    static BUILD: RefCell<Option<Build>> = const { RefCell::new(None) };
    /// Bumped by each build begun, so a timer of one replaced stops.
    static CHAIN: Cell<u64> = const { Cell::new(0) };
}

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    /// Off the IC there is no instruction count: the pages a step takes.
    pub static STEP_PAGES: Cell<usize> = const { Cell::new(usize::MAX) };
    static TAKEN: Cell<usize> = const { Cell::new(0) };
}

fn spent(limit: u64) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        ic_cdk::api::instruction_counter() >= limit
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = limit;
        TAKEN.with(|t| t.get()) >= STEP_PAGES.with(|p| p.get())
    }
}

fn publish() {
    let root = TREE.with(|t| t.borrow().root_hash());
    #[cfg(target_arch = "wasm32")]
    ic_cdk::api::certified_data_set(root);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = root;
}

/// After install or upgrade: the tree of nothing served, then the
/// served commit's, as far as `IN_UPGRADE` goes, and the rest (and then
/// the next commit's, if one was being certified) in timer steps.
pub fn restart() {
    let mut tree = HttpCertificationTree::default();
    insert_fixed(&mut tree, None);
    TREE.with(|t| *t.borrow_mut() = tree);
    LIVE.with(|l| *l.borrow_mut() = None);
    BUILD.with(|b| *b.borrow_mut() = None);
    publish();
    let s = store::state();
    if let Some(live) = s.live.clone() {
        match Served::new(live, s.git_canister) {
            Ok(served) => begin(Target::Live, served),
            Err(e) => {
                // The module before took it: a later one may read the
                // headers file more strictly. Served as nothing, with the
                // reason, until the next commit.
                let mut s = s.clone();
                s.error = Some(format!("the served commit could not be served again: {e}"));
                s.live = None;
                store::save(&s);
                begin_next();
            }
        }
    } else {
        begin_next();
    }
    run(IN_UPGRADE);
}

/// Serve nothing: the tree of no commit, and any build dropped, its
/// timer with it.
pub fn serve_nothing() {
    CHAIN.with(|c| c.set(c.get() + 1));
    BUILD.with(|b| *b.borrow_mut() = None);
    LIVE.with(|l| *l.borrow_mut() = None);
    let mut tree = HttpCertificationTree::default();
    insert_fixed(&mut tree, None);
    TREE.with(|t| *t.borrow_mut() = tree);
    publish();
}

fn begin_next() {
    let s = store::state();
    let Some(next) = s.next.clone() else { return };
    match Served::new(next, s.git_canister) {
        Ok(served) => begin(Target::Next, served),
        Err(e) => {
            let mut s = s;
            s.error = Some(e);
            s.next = None;
            store::save(&s);
        }
    }
}

fn begin(target: Target, served: Served) {
    CHAIN.with(|c| c.set(c.get() + 1));
    BUILD.with(|b| *b.borrow_mut() = Some(Build { target, served, tree: HttpCertificationTree::default(), at: 0 }));
}

/// Take `next` (staged and checked by `commit`) to serve: certify it as
/// far as `IN_UPDATE` goes, and the rest in timer steps. A build of the
/// commit served (after an upgrade) finishes first; one of an earlier
/// next is dropped. `Ok(true)` when it is served on return.
pub fn take_next(served: Served) -> bool {
    let live_building = BUILD.with(|b| b.borrow().as_ref().is_some_and(|b| b.target == Target::Live));
    if !live_building {
        begin(Target::Next, served);
    }
    run(IN_UPDATE)
}

/// Build as far as `limit`, switching what is served at the end of each
/// build, and arm a timer for what is left. `true` when nothing is left.
fn run(limit: u64) -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    TAKEN.with(|t| t.set(0));
    loop {
        match step(limit) {
            Some(true) => continue,
            Some(false) => {
                arm();
                return false;
            }
            None => return true,
        }
    }
}

/// One build as far as `limit`: `Some(true)` if it finished (and another
/// may be due), `Some(false)` if it did not, `None` if there was none.
fn step(limit: u64) -> Option<bool> {
    let done = BUILD.with(|b| {
        let mut b = b.borrow_mut();
        let build = b.as_mut()?;
        while build.at < build.served.rel.pages.len() {
            if spent(limit) {
                return Some(false);
            }
            insert_page(&mut build.tree, &build.served, &build.served.rel.pages[build.at]);
            build.at += 1;
            #[cfg(not(target_arch = "wasm32"))]
            TAKEN.with(|t| t.set(t.get() + 1));
        }
        Some(true)
    })?;
    if !done {
        return Some(false);
    }
    let build = BUILD.with(|b| b.borrow_mut().take()).expect("a build that finished");
    finish(build);
    Some(true)
}

fn finish(mut build: Build) {
    insert_fixed(&mut build.tree, Some(&build.served));
    let mut s = store::state();
    if build.target == Target::Next {
        let old: BTreeSet<Vec<u8>> = s.live.iter().flat_map(|r| r.pages.iter().map(|p| p.oid.to_vec())).collect();
        s.live = Some(build.served.rel.clone());
        s.next = None;
        s.error = None;
        store::save(&s);
        // What the commit served before had and this one has not.
        let keep: BTreeSet<Vec<u8>> = build.served.rel.pages.iter().map(|p| p.oid.to_vec()).collect();
        let gone: Vec<Vec<u8>> = old.difference(&keep).cloned().collect();
        store::forget(&gone);
    }
    TREE.with(|t| *t.borrow_mut() = build.tree);
    LIVE.with(|l| *l.borrow_mut() = Some(build.served));
    publish();
    if build.target == Target::Live {
        begin_next();
    }
}

fn arm() {
    let chain = CHAIN.with(|c| c.get());
    next_step(chain);
}

#[cfg(target_arch = "wasm32")]
fn next_step(chain: u64) {
    // `run` arms the next, while there is one.
    ic_cdk_timers::set_timer(std::time::Duration::ZERO, async move {
        if CHAIN.with(|c| c.get()) == chain {
            run(IN_UPDATE);
        }
    });
}

#[cfg(not(target_arch = "wasm32"))]
fn next_step(_chain: u64) {}

/// Off the IC: what the timer would run.
#[cfg(test)]
pub fn run_timer_for_tests() -> bool {
    run(IN_UPDATE)
}

/// The answer to a request, with the certificate the gateway checks it
/// by, when there is one to give (a query).
pub fn http_request(url: &str, method: &str, range: Option<&str>) -> HttpResponse {
    let path = ic_git_serve::request_path(url);
    let path = path.as_ref();
    let (mut res, at, c) = LIVE.with(|l| answer(l.borrow().as_ref(), path, method, chunk_asked(range)));
    if let (Some(cert_bytes), Some(c)) = (data_certificate(), c) {
        let e = entry(&at, &c);
        if let Ok(tree) = TREE.with(|t| t.borrow().witness(&e, path)) {
            res.headers.push(cert::certificate_header(&cert_bytes, &tree, &at.to_expr_path()));
        }
    }
    res
}

/// The answer at `path`, the tree path of its entry, and its
/// certification as made when it was certified.
fn answer(served: Option<&Served>, path: &str, method: &str, chunk: usize) -> (HttpResponse, HttpCertificationPath<'static>, Option<HttpCertification>) {
    if path == DOMAINS {
        let res = domains_answer();
        let c = cert::certify_response(cel(), &res, None);
        return (res, HttpCertificationPath::exact(DOMAINS), c);
    }
    let Some(s) = served else {
        let res = no_commit();
        let c = cert::certify_response(cel(), &res, Some(body_hash(&res)));
        return (res, HttpCertificationPath::wildcard(""), c);
    };
    if path == WELL_KNOWN {
        let res = s.well_known();
        let c = cert::certify_response(cel(), &res, None);
        return (res, HttpCertificationPath::exact(WELL_KNOWN), c);
    }
    let page = path.strip_prefix('/').and_then(|u| s.by_url.get(u)).map(|&i| &s.rel.pages[i]);
    let Some(page) = page else {
        let (res, hash) = s.miss(true);
        let c = cert::certify_response(cel(), &res, Some(hash));
        return (res, HttpCertificationPath::wildcard(""), c);
    };
    let chunk = if chunk < chunk_count(page.size as usize) { chunk } else { 0 };
    let body = store::chunk(&page.oid, chunk as u32).unwrap_or_default();
    let res = s.page_answer(page, chunk, body);
    let hash = Some(stored_hash(page, chunk));
    let c = if chunk == 0 {
        cert::certify_response(cel(), &res, hash)
    } else {
        let req = cert::request(method, path, vec![cert::range_header(chunk * CHUNK)]);
        cert::certify_full(chunk_cel(), &req, &res, hash)
    };
    (res, HttpCertificationPath::exact(path.to_string()), c)
}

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

/// Whether the tree holds the entry the answer at `path` is checked by,
/// and the witness for it shows the tree's root (tests).
#[cfg(test)]
pub fn certified(path: &str, method: &str, range: Option<&str>) -> bool {
    let (_, at, c) = LIVE.with(|l| answer(l.borrow().as_ref(), path, method, chunk_asked(range)));
    let Some(c) = c else { return false };
    TREE.with(|t| {
        let mut t = t.borrow_mut();
        let root = t.root_hash();
        let e = entry(&at, &c);
        let shown = t.witness(&e, path).is_ok_and(|w| w.digest() == root);
        // The entry is in the tree: taking it out changes the root.
        t.delete(&e);
        let held = t.root_hash() != root;
        t.insert(&e);
        shown && held
    })
}

/// The root of the tree served: what the certified data is (tests).
#[cfg(test)]
pub fn root_for_tests() -> [u8; 32] {
    TREE.with(|t| t.borrow().root_hash())
}

/// Whether the tree holds an entry for `res` as the answer at `path`
/// (an exact path; tests).
#[cfg(test)]
pub fn certified_answer(path: &str, res: &HttpResponse) -> bool {
    let Some(c) = cert::certify_response(cel(), res, None) else { return false };
    TREE.with(|t| {
        let mut t = t.borrow_mut();
        let root = t.root_hash();
        let at = HttpCertificationPath::exact(path.to_string());
        let e = entry(&at, &c);
        t.delete(&e);
        let held = t.root_hash() != root;
        if held {
            t.insert(&e);
        }
        held
    })
}
