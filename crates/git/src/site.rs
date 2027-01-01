//! F0 (VISION.md section 2): serve a committed static bundle over
//! http_request.
//!
//! GET /site/<repo>/<path> resolves <path> within the tree of the repo's
//! served commit (under the configured root directory) and serves the blob.
//! The served commit is the deploy-branch tip when the repo requires no
//! votes, and otherwise the newest approved commit on that branch, which
//! `advance` records whenever the approvals change and the deploy queue is
//! sent the same commit: the site and the app follow the same approvals. The
//! serving code and the source of truth are the same audited canister: what
//! is served IS what is committed, and every response names the commit it
//! came from (X-Ic-Git-Commit) -- the binding a client-side verifier (F2)
//! checks against the ProvenanceRegistry.
//!
//! Every answer here is certified (certify.rs): the IC's gateway at a
//! non-raw host passes it with the subnet's certificate over its bytes,
//! and the raw host passes it as before, where the clients verify by hash
//! (the F2 story). One URL, one answer: `served` takes a bare blob path or
//! a directory with or without its trailing slash, and anything else is
//! the site's one miss, so the certified set is exactly the bundle. A blob
//! above the single-response cap (`MAX_BODY`), up to `MAX_FILE`, is
//! answered in chunks, each certified (`chunk_asked`, docs/LARGE_SITES.md
//! section 2); a larger one is refused. A bundle with a `200.html` at its
//! root answers every miss with it (`FALLBACK_PAGE`).

use crate::object;
use crate::store::{self, ObjectType};
use crate::tree_walk;
use candid::CandidType;
use core::ops::Range;
use ic_dev_kit_rs::http::HttpResponse;
use serde::{Deserialize, Serialize};

/// Per-repo site config (META key `site:{repo}`). Existence turns serving on.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct SiteConfig {
    /// Directory within the repo tree the bundle is served from; "" = root.
    pub root: String,
    /// The site's own domains (docs/TENANCY.md, "Custom domains"): a
    /// request whose Host is one of them is the site, from its root. Each
    /// is held by one repo; `check_domain` says what one may be. A config
    /// stored before the field has none.
    #[serde(default)]
    pub domains: Vec<String>,
}

fn site_key(repo: &str) -> String {
    format!("site:{repo}")
}

const SITE_PREFIX: &str = "site:";

/// Turn serving on from `root`. The domains, if any, stay as they are.
pub fn set_config(repo: &str, root: String) -> Result<(), String> {
    if !store::repo_exists(repo) {
        return Err(format!("no such repo: {repo}"));
    }
    ic_git_types::deploy::check_config_path("a site's root", &root)?;
    let root = root.trim_matches('/').to_string();
    let domains = get_config(repo).map(|c| c.domains).unwrap_or_default();
    crate::kv::set_json(&site_key(repo), &SiteConfig { root, domains });
    crate::certify::site_changed(repo);
    Ok(())
}

#[cfg(test)]
pub(crate) fn clear_config_for_tests(repo: &str) {
    crate::kv::remove(&site_key(repo));
}

pub fn get_config(repo: &str) -> Option<SiteConfig> {
    crate::kv::get_json(&site_key(repo))
}

/// How many domains one site may have.
pub const MAX_DOMAINS: usize = ic_git_types::git_side::MAX_SITE_DOMAINS;

/// What a site's domain may be: the one rule both sides check names by
/// (ic_git_types::domains, which has it in full).
pub use ic_git_types::domains::check as check_domain;

/// Name the site's domains, replacing what it had: the whole list, so a
/// lost answer is settled by asking again, and an empty one takes the site
/// off every domain. The site must be configured already: naming a domain
/// does not turn serving on. A list that adds a domain to a site of more
/// pages than are certified at that many domains is refused: a domain
/// serves nothing it cannot certify (certify.rs `DOMAIN_ENTRY_CAP`,
/// `SITE_FILE_CAP`), and has no raw host to serve it at instead.
///
/// A domain another repo holds moves to this one when it is among
/// `proven`: the names the authority found the proof of for this repo in
/// the call that sends the list (its TXT record at `_ic-git.<domain>`
/// reads the repo's name; authority dns_proof.rs). It moves in this one
/// change: the holder loses that name and nothing else, and its entries
/// at it are certified away in the message that certifies this site's
/// there (`certify::domains_taken`), so the domain is the one site's or
/// the other's and never no site's. A held name not among them is
/// refused, the whole list with it, as every held name was until 2026-12,
/// when a move was two changes (the holder's giving the domain up, and
/// the other's naming it) and the domain was served nothing between them.
/// Every name the site does not hold as the list lands must be among
/// `proven`, whether another site holds it or none does. The authority
/// proves only what a list adds to what it read: a name the site held
/// then, and that another site took with its proof before the list landed
/// (and may have given up since), is refused here rather than taken back
/// unproven. A list takes
/// from one other site at a time: what the message spends on the
/// holder's entries is then at most one site's (`DOMAIN_ENTRY_CAP`).
///
/// The work is bounded by the limit and not by the list: a list longer
/// than `MAX_DOMAINS` is refused before anything is read (a repeat
/// counts), and so is a longer `proven`; the names are checked before any
/// other site's config is read, the configs are walked once for all of
/// them, and a list that is what the site has already changes and
/// certifies nothing. Until 2026-11 the limit was checked last, after a
/// walk of every site config for each element of a list of any length.
pub fn set_domains(repo: &str, domains: Vec<String>, proven: Vec<String>) -> Result<(), String> {
    set_domains_as_seen(repo, domains, proven, None)
}

/// `set_domains`, with whose each name the list adds was when the
/// authority judged that this repo may name it (`GitSide::set_site_domains`,
/// `seen`). It judged before it looked the proofs up, and this is the
/// message that changes the domains, so it is here that what it judged
/// must still hold: a name another call has named since, or that is now
/// under a domain one has, is refused, the whole list with it. Without
/// it two accounts that named one free domain at the same time would both
/// be judged to be naming a free one, and the later would take it from
/// the earlier.
pub fn set_domains_as_seen(repo: &str, domains: Vec<String>, proven: Vec<String>, seen: Option<Vec<ic_git_types::git_side::DomainSeen>>) -> Result<(), String> {
    let Some(mut cfg) = get_config(repo) else {
        return Err(if store::repo_exists(repo) {
            format!("no site configured for {repo}: set_site first")
        } else {
            format!("no such repo: {repo}")
        });
    };
    if domains.len() > MAX_DOMAINS || proven.len() > MAX_DOMAINS {
        return Err(format!("a site has at most {MAX_DOMAINS} domains"));
    }
    let mut names: Vec<String> = Vec::new();
    for d in domains {
        let d = ic_git_types::domains::normalize(&d);
        check_domain(&d)?;
        if !names.contains(&d) {
            names.push(d);
        }
    }
    if names == cfg.domains {
        return Ok(());
    }
    let proven: Vec<String> = proven.iter().map(|d| ic_git_types::domains::normalize(d)).collect();
    let configs = if names.is_empty() { Vec::new() } else { all_configs() };
    if let Some(seen) = &seen {
        for d in names.iter().filter(|d| !cfg.domains.contains(d) && proven.contains(d)) {
            // An authority of before 2026-12 was not told the names
            // under it and judged without them (`below` is `None`): what
            // it did see is held to.
            let now = domain_site_in(&configs, d);
            let same = |s: &ic_git_types::git_side::DomainSite| s.repo == now.repo && s.under == now.under && (s.below.is_none() || s.below == now.below);
            if !seen.iter().any(|s| s.domain == *d && same(&s.at)) {
                return Err(format!("{d:?}, or a domain above or under it, changed hands while its proof was looked up: nothing was changed, try again"));
            }
        }
    }
    // The site the list takes from, as it is left, and what it loses.
    let mut taken: Option<(String, SiteConfig, Vec<String>)> = None;
    for (holder, mut other) in configs {
        if holder == repo {
            continue;
        }
        let lost: Vec<String> = names.iter().filter(|d| other.domains.contains(d)).cloned().collect();
        let Some(first) = lost.first() else { continue };
        if let Some(d) = lost.iter().find(|d| !proven.contains(d)) {
            return Err(format!(
                "{d:?} is held by {holder}; it moves to this site with its proof, a TXT record at {} that reads {repo:?}",
                ic_git_types::domains::proof_name(d)
            ));
        }
        if let Some((before, _, theirs)) = &taken {
            return Err(format!(
                "a change of a site's domains takes them from one other site at a time: {:?} is held by {before} and {first:?} by {holder}; \
                 take one site's in a change of its own first",
                theirs[0]
            ));
        }
        other.domains.retain(|d| !lost.contains(d));
        taken = Some((holder, other, lost));
    }
    if let Some(d) = names.iter().find(|d| !cfg.domains.contains(d) && !proven.contains(d)) {
        return Err(format!(
            "{d:?} is not this site's: it is named with its proof, a TXT record at {} that reads {repo:?}",
            ic_git_types::domains::proof_name(d)
        ));
    }
    // A site served at its domains is certified there, page by page, or
    // not served there at all (`too_large`): a list that adds a domain to
    // a site past that is refused. One that only gives some up is not.
    // A site with a host of its own is certified there, not here.
    if names.iter().any(|d| !cfg.domains.contains(d)) && !hosted(repo) && !crate::certify::fits_at_domains(repo, names.len()) {
        return Err(format!(
            "{repo}'s site has more pages than are certified at {} domain(s) ({} files a site, {} entries at its domains, \
             one for each page, domain and method): it is served at /site/{repo}/ on the canister's raw host",
            names.len(),
            crate::certify::SITE_FILE_CAP,
            crate::certify::DOMAIN_ENTRY_CAP
        ));
    }
    cfg.domains = names;
    if let Some((holder, other, _)) = &taken {
        crate::kv::set_json(&site_key(holder), other);
    }
    crate::kv::set_json(&site_key(repo), &cfg);
    // The domains file, and the site's entries at its domains: with the
    // holder's at the names it lost gone, in the same message.
    crate::certify::domains_changed();
    match &taken {
        Some((holder, _, lost)) => crate::certify::domains_taken(repo, holder, lost),
        None => crate::certify::site_changed(repo),
    }
    Ok(())
}

/// Every site config, by repo.
pub(crate) fn all_configs() -> Vec<(String, SiteConfig)> {
    crate::kv::keys_with_prefix(SITE_PREFIX)
        .into_iter()
        .filter_map(|k| crate::kv::get_json(&k).map(|c| (k[SITE_PREFIX.len()..].to_string(), c)))
        .collect()
}

/// A request's path as the verifying gateway reads it: percent-decoded.
pub use ic_git_serve::request_path;

/// Whether the site is served from a host of its own (site_hosts.rs):
/// then its domains are the host's to serve, and this canister neither
/// serves nor certifies anything at them, nor lists them in its domains
/// file. The site still holds them here, where the list is kept and
/// proven.
pub fn hosted(repo: &str) -> bool {
    crate::site_hosts::get(repo).is_some()
}

/// The domains this canister serves the site at: its own, unless it has
/// a host (`hosted`), which serves them.
pub fn domains_here(repo: &str, cfg: &SiteConfig) -> Vec<String> {
    if hosted(repo) {
        Vec::new()
    } else {
        cfg.domains.clone()
    }
}

/// The repo whose site holds this domain (a name as `check_domain` takes
/// it). A walk of the site configs: there are few, and only a request on
/// a domain makes it.
pub fn repo_for_domain(domain: &str) -> Option<String> {
    all_configs()
        .into_iter()
        .find(|(_, c)| c.domains.iter().any(|d| d == domain))
        .map(|(repo, _)| repo)
}

/// Whose a domain is: the repo that holds it, the nearest domain
/// above it that a site holds, with that site's repo, and the names
/// under it that sites hold, with theirs (`get_domain_site`). One walk of the site configs. The authority
/// reads it before a list names the domain; a verifier reads it to find
/// the site a name is served as, and takes that only as the site's host
/// certifies it (docs/EXTENSION.md).
pub fn domain_site(domain: &str) -> ic_git_types::git_side::DomainSite {
    domain_site_in(&all_configs(), domain)
}

/// `domain_site`, among site configs already read.
fn domain_site_in(configs: &[(String, SiteConfig)], domain: &str) -> ic_git_types::git_side::DomainSite {
    use ic_git_types::git_side::{DomainSite, DomainUnder};
    let domain = ic_git_types::domains::normalize(domain);
    if domain.len() > 253 {
        return DomainSite::default();
    }
    let holder = |name: &str| configs.iter().find(|(_, c)| c.domains.iter().any(|d| d == name)).map(|(repo, _)| repo.clone());
    let mut under = None;
    let mut rest = domain.as_str();
    while let Some((_, above)) = rest.split_once('.') {
        if !above.contains('.') {
            break;
        }
        if let Some(repo) = holder(above) {
            under = Some(DomainUnder { domain: above.to_string(), repo });
            break;
        }
        rest = above;
    }
    let suffix = format!(".{domain}");
    // One name a site: whose the names are is what is asked, and a site
    // of many names under the domain is one holder.
    let mut below: Vec<DomainUnder> = configs
        .iter()
        .filter_map(|(repo, c)| c.domains.iter().filter(|d| d.ends_with(&suffix)).min().map(|d| DomainUnder { domain: d.clone(), repo: repo.clone() }))
        .collect();
    below.sort_by(|a, b| a.domain.cmp(&b.domain));
    below.truncate(ic_git_types::git_side::MAX_DOMAINS_BELOW);
    DomainSite { repo: holder(&domain), under, below: Some(below) }
}

/// A Host header as a domain: lowercase, without a port or a trailing dot.
/// An IPv6 literal is kept whole, brackets and all, and is no domain.
pub(crate) fn host_name(host: &str) -> String {
    let host = host.trim().to_ascii_lowercase();
    if host.starts_with('[') {
        return host;
    }
    let name = match host.rsplit_once(':') {
        Some((n, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => n,
        _ => host.as_str(),
    };
    name.trim_end_matches('.').to_string()
}

/// What a request's Host names.
#[derive(Debug, PartialEq, Eq)]
pub enum HostOf {
    /// The canister itself: a host that could not be a domain
    /// (`check_domain`: a gateway host naming a canister by its id, the
    /// local one, an IP), or none. Nothing is walked to know it.
    Canister,
    /// One of a site's domains: the repo whose site it is.
    Site(String),
    /// A domain no site here holds: one a site gave up, which the boundary
    /// nodes may route here still (a move from one site to another is one
    /// change, `set_domains`, and leaves the domain no site's at no
    /// moment). Nothing of this canister is served there but the
    /// domains file and a 404: its own routes, the other sites under
    /// `/site/` among them, are served at its own hosts only. Until
    /// 2026-12 such a Host was the canister's, and any site here, the
    /// index and the API were served on that domain's origin (an audit
    /// medium).
    Unheld,
}

/// What a request's Host names (`HostOf`).
pub fn host_of(host: Option<&str>) -> HostOf {
    let Some(host) = host else { return HostOf::Canister };
    let name = host_name(host);
    if check_domain(&name).is_err() {
        return HostOf::Canister;
    }
    // A domain of a site with a host of its own is served there: here it
    // is as no site's.
    repo_for_domain(&name).filter(|r| !hosted(r)).map_or(HostOf::Unheld, HostOf::Site)
}

/// The repo whose site a request is for, by its Host: one of the site's
/// domains (`host_of`).
pub fn repo_for_host(host: Option<&str>) -> Option<String> {
    match host_of(host) {
        HostOf::Site(repo) => Some(repo),
        HostOf::Canister | HostOf::Unheld => None,
    }
}

/// `/.well-known/ic-domains`: every domain any site here is served at, one
/// per line, sorted. The IC's boundary nodes read it when a domain is
/// registered for this canister, and refuse one it does not list. The
/// domains of a site with a host of its own are in the host's file
/// instead (`hosted`).
pub fn domains_file() -> String {
    let mut all: Vec<String> = all_configs().into_iter().flat_map(|(r, c)| domains_here(&r, &c)).collect();
    all.sort();
    all.dedup();
    all.into_iter().map(|d| d + "\n").collect()
}

/// GET /.well-known/ic-domains, as certified (certify.rs).
pub fn domains_response() -> HttpResponse {
    expressed(crate::git_response(200, "text/plain", domains_file().into_bytes()))
}

/// GET /, the canister's index: its name and its repos, one per line.
/// Certified beside a domain's root when a site has a domain
/// (certify.rs, the shadows), so it is one function's answer.
pub fn index_response() -> HttpResponse {
    let repos = store::list_repos().join("\n");
    expressed(crate::git_response(200, "text/plain", format!("ic-git\n\nrepos:\n{repos}\n").into_bytes()))
}

/// The canister's 404 for a path that is nothing of it. Certified beside
/// a domain's pages (certify.rs, the shadows), so it is one function's
/// answer.
pub fn not_found() -> HttpResponse {
    expressed(crate::git_response(404, "text/plain", b"not found\n".to_vec()))
}

/// With the header that names what its certificate covers (certify.rs):
/// on every answer of `serve` and on the pages beside it, before any is
/// hashed. And with `X-Content-Type-Options: nosniff`
/// (`ic_git_serve::headers::DEFAULTS`, as a site host's answers have it),
/// which the certificate covers: a page, a chunk, a redirect, a miss or a
/// refusal is taken by a browser for the type it says and no other, so a
/// file of a bundle that is no script by its name (an upload, a JSON
/// answer) is not run as one for what its bytes look like. Until 2026-12
/// no site answer here said so (audit 2026-12-21, a low). Each answer
/// passes here once.
fn expressed(mut res: HttpResponse) -> HttpResponse {
    ic_git_serve::headers::defaults(&mut res);
    res.headers.push(crate::certify::expression_header());
    res
}

/// One answer's largest body, and the chunk a larger one is answered
/// in (ic_git_serve, shared with the site hosts). Public because the
/// registry publisher refuses to attest a body larger than one answer:
/// its verifiers read a site's entrypoint whole.
pub use ic_git_serve::{chunk_asked, CHUNK, MAX_BODY};

/// The largest blob a site answers, in chunks: at most 18 of them. A
/// chunk's answer inflates the whole blob it is cut from (the store keeps
/// it deflated): measured (canbench 0.6, this workspace's release
/// profile, 2026-12-11), any chunk of a 9.96 MB script is 1.09 billion
/// instructions, about 110 a byte, so 32 MiB is about 3.7 billion of a
/// query's 5 billion (docs/LARGE_SITES.md, "Measurements"). A larger blob
/// is answered 413.
pub const MAX_FILE: usize = 32 << 20;

/// How many chunks a blob of `len` bytes is answered in: one for a blob
/// answered whole, and for one past `MAX_FILE`, whose answer is the 413.
pub(crate) fn chunks_of(len: usize) -> usize {
    if len > MAX_BODY && len <= MAX_FILE {
        len.div_ceil(CHUNK)
    } else {
        1
    }
}

/// The page of a site's bundle that answers every miss, with status 200,
/// where it has one: `200.html` at the bundle's root, of at most
/// `MAX_BODY` bytes (the convention of static hosts that serve
/// single-page apps; a site copies its `index.html` there, which git
/// stores once). Every miss gets it, a missing script among them, since
/// the certification is by path prefix and cannot tell a page from an
/// asset (docs/LARGE_SITES.md section 4). It is the commit's own: a
/// governed repo's is approved with the rest of the commit, and a
/// verifier reads it from the commit as it reads any page, by the
/// `X-Ic-Git-Path` the answer names. Without one, a miss is the 404.
pub use ic_git_serve::FALLBACK_PAGE;

/// Byte offset of `needle` in `hay` at or after `from`.
fn find_from(hay: &str, needle: &str, from: usize) -> Option<usize> {
    hay.get(from..).and_then(|s| s.find(needle)).map(|p| p + from)
}

/// One tag, as the browser's tokenizer reads it.
struct Tag<'a> {
    /// Each attribute's name, and where its value lies in the page, so the
    /// value can be read lowercased or as written.
    attrs: Vec<(&'a str, Range<usize>)>,
    /// Offset of the closing `>`.
    end: usize,
    /// A `/` right before the `>`, outside an unquoted value.
    self_closing: bool,
}

impl Tag<'_> {
    /// Where the value of attribute `name` lies: its FIRST occurrence, which
    /// is also the one the browser keeps.
    fn value(&self, name: &str) -> Option<Range<usize>> {
        self.attrs.iter().find(|(n, _)| *n == name).map(|(_, v)| v.clone())
    }
}

/// One tag's attributes, tokenized the way the browser's tokenizer does it,
/// because every divergence from that tokenizer fails open: a new attribute
/// may begin after whitespace, a `/`, or a closing quote (so `<script/src=a>`
/// and `<script data-x="y"src=a>` both carry `src`); quotes delimit a value
/// only immediately after `=` and are literal bytes anywhere else (so
/// `alt=it's` opens nothing); an unquoted value ends at whitespace or `>`.
/// `None` if the tag never closes.
///
/// "Whitespace" throughout is `u8::is_ascii_whitespace`, which is exactly the
/// HTML tokenizer's set -- TAB, LF, FF, CR, SPACE, and NOT vertical tab
/// (0x0B). The match matters: a VT inside an unquoted value stays inside the
/// value for the browser, so `src=x\x0Bintegrity=y` carries no integrity
/// attribute and must not be read as one (there is a test pinning this, and
/// the JS port's isWs must keep the same five characters).
fn parse_tag(hay: &str, from: usize) -> Option<Tag<'_>> {
    let b = hay.as_bytes();
    let mut attrs = Vec::new();
    let mut i = from;
    loop {
        let mut self_closing = false;
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            self_closing = b[i] == b'/';
            i += 1;
        }
        if i >= b.len() {
            return None;
        }
        if b[i] == b'>' {
            return Some(Tag { attrs, end: i, self_closing });
        }
        let name_start = i;
        // A leading `=` is part of the name to the tokenizer, not a value
        // separator: `<a ='>...` is attribute `='` and the tag ends at `>`.
        if b[i] == b'=' {
            i += 1;
        }
        while i < b.len() && !b[i].is_ascii_whitespace() && !matches!(b[i], b'/' | b'=' | b'>') {
            i += 1;
        }
        let name = &hay[name_start..i];
        let mut j = i;
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < b.len() && b[j] == b'=' {
            j += 1;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if j >= b.len() {
                return None;
            }
            let value = match b[j] {
                q @ (b'"' | b'\'') => {
                    let vs = j + 1;
                    let ve = find_from(hay, if q == b'"' { "\"" } else { "'" }, vs)?;
                    j = ve + 1;
                    vs..ve
                }
                _ => {
                    let vs = j;
                    while j < b.len() && !b[j].is_ascii_whitespace() && b[j] != b'>' {
                        j += 1;
                    }
                    vs..j
                }
            };
            attrs.push((name, value));
            i = j;
        } else {
            attrs.push((name, i..i));
        }
    }
}

/// Where a tag name starting at `from` ends as the tokenizer reads it: at
/// whitespace, `/` or `>`, so `<a"b='>` is one tag named `a"b='` and
/// `<script-x>` is not a script.
fn tag_name_end(b: &[u8], from: usize) -> usize {
    let mut e = from;
    while e < b.len() && !b[e].is_ascii_whitespace() && !matches!(b[e], b'/' | b'>') {
        e += 1;
    }
    e
}

/// Where a comment opened at `lt` ends (the offset just past it), as the
/// browser's tokenizer ends it: `<!-->` and `<!--->` close at once; any
/// other comment at the first `-->` or `--!>` after its `<!--`, whichever
/// comes first. `None`: it runs to the end of the document, so nothing after
/// it is markup.
fn comment_end(hay: &str, lt: usize) -> Option<usize> {
    let rest = &hay[lt..];
    if rest.starts_with("<!-->") {
        return Some(lt + 5);
    }
    if rest.starts_with("<!--->") {
        return Some(lt + 6);
    }
    [("-->", 3), ("--!>", 4)]
        .iter()
        .filter_map(|(m, n)| find_from(hay, m, lt + 4).map(|p| p + n))
        .min()
}

/// Offset of the end tag that closes raw-text element `tag` opened before
/// `from`: the first `</tag` followed by whitespace, `/` or `>` (the
/// tokenizer's "appropriate end tag"). `None` when there is none, and the
/// element would swallow the rest of the document.
fn raw_text_end(hay: &str, from: usize, tag: &str) -> Option<usize> {
    let close = format!("</{tag}");
    let b = hay.as_bytes();
    let mut at = from;
    loop {
        let p = find_from(hay, &close, at)?;
        match b.get(p + close.len()) {
            Some(c) if c.is_ascii_whitespace() || matches!(c, b'/' | b'>') => return Some(p),
            Some(_) => at = p + close.len(),
            None => return None,
        }
    }
}

/// True when an `integrity` value holds at least one token the SRI spec
/// recognizes: `sha256-`/`sha384-`/`sha512-` plus base64, options after `?`.
/// Presence of the attribute proves nothing -- the spec makes the browser
/// IGNORE metadata that parses to an empty set, so `integrity=""` or a
/// malformed value loads the resource with no check at all.
///
/// A token counts only if the browser's grammar would KEEP it. The CSP
/// base64-value grammar is `1*(ALPHA/DIGIT/"+"/"/"/"-"/"_") *2("=")` --
/// padding is trailing only, two at most, never the whole value -- so
/// `sha384-====` fails it, the browser discards the metadata, and the
/// resource loads unchecked. This check is a strict SUBSET of that grammar
/// (the base64url chars `-`/`_` are refused too): a token we keep and the
/// browser discards is a false accept, while a token we discard and the
/// browser keeps merely fails closed at digest time -- the browser blocks the
/// load -- so tightness costs nothing.
///
/// `value` is the attribute as the page wrote it, never lowercased: Chrome
/// and Firefox both discard an algorithm in any other case, so
/// `integrity="SHA384-..."` loads unchecked (measured, docs/EXTENSION.md).
fn integrity_enforceable(value: &str) -> bool {
    value.split_ascii_whitespace().any(|tok| {
        ["sha256-", "sha384-", "sha512-"]
            .iter()
            .find_map(|p| tok.strip_prefix(p))
            .and_then(|rest| rest.split('?').next())
            .is_some_and(|h| {
                let body = h.trim_end_matches('=');
                !body.is_empty()
                    && h.len() - body.len() <= 2
                    && body
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/'))
            })
    })
}

/// Guard for values compared against keywords: the browser decodes character
/// references in attribute values and this scanner does not, so to the
/// browser `rel="style&#115;heet"` IS a stylesheet. A `&` in a value a
/// decision keys on is refused rather than compared wrong; no keyword value
/// (`rel`, `type`, `http-equiv`) legitimately contains one.
fn char_ref_free<'a>(tag: &str, name: &str, value: &'a str) -> Result<&'a str, String> {
    if value.contains('&') {
        Err(format!(
            "<{tag} {name}=...> value holds a character reference this scanner does not decode"
        ))
    } else {
        Ok(value)
    }
}

/// Whether URL attribute `name` on `tag` runs script when followed: a
/// `javascript:` URL, which the pinned policy refuses (a hash matches no
/// URL). The browser decodes character references and drops every tab and
/// newline, and leading spaces and controls, before it reads the scheme; a
/// reference before the first `/`, `?` or `#` could spell one, so it is
/// refused rather than decoded -- query strings keep their `&`.
fn script_url(tag: &str, name: &str, value: &str) -> Option<String> {
    let head = value.find(['/', '?', '#']).unwrap_or(value.len());
    if value[..head].contains('&') {
        return Some(format!(
            "<{tag} {name}=...> holds a character reference where a URL scheme could be"
        ));
    }
    let cleaned: String = value.chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect();
    if cleaned.trim_start_matches(|c: char| c <= ' ').starts_with("javascript:") {
        return Some(format!(
            "<{tag} {name}=\"javascript:...\"> runs script from a URL, which the pinned policy refuses"
        ));
    }
    None
}

/// Why inline style text `css` (lowercased) cannot be pinned, or `None`: an
/// `@import` loads a stylesheet no hash admits. CSS decodes an escape inside
/// an at-rule's name (`@\69mport`) and this scanner does not, so a name
/// holding one is refused rather than compared wrong; an `@` that is itself
/// escaped (`.\@md` in a selector) starts no at-rule.
fn style_import(css: &str) -> Option<String> {
    if css.contains("@import") {
        return Some(
            "<style> holds an @import, which the pinned policy refuses; inline what it imports"
                .to_string(),
        );
    }
    let b = css.as_bytes();
    let escaped = css.match_indices('@').any(|(p, _)| {
        (p == 0 || b[p - 1] != b'\\')
            && css[p + 1..]
                .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .starts_with('\\')
    });
    escaped.then(|| {
        "<style> holds an at-rule whose name is escaped, where an @import could be; write it plainly"
            .to_string()
    })
}

/// Start tags that end an `<svg>` or `<math>` (the HTML parser's list; `font`
/// only with some attributes there, always here).
const BREAKOUT: &[&str] = &[
    "b", "big", "blockquote", "body", "br", "center", "code", "dd", "div", "dl", "dt", "em",
    "embed", "font", "h1", "h2", "h3", "h4", "h5", "h6", "head", "hr", "i", "img", "li",
    "listing", "menu", "meta", "nobr", "ol", "p", "pre", "ruby", "s", "small", "span", "strong",
    "strike", "sub", "sup", "table", "tt", "u", "ul", "var",
];

/// Elements inside an `<svg>` or `<math>` whose content is parsed as HTML.
const INTEGRATION: &[&str] = &[
    "foreignobject", "desc", "title", "mi", "mo", "mn", "ms", "mtext", "annotation-xml",
];

/// The MIME types a `<script type=...>` runs as JavaScript.
const JS_TYPES: &[&str] = &[
    "application/ecmascript",
    "application/javascript",
    "application/x-ecmascript",
    "application/x-javascript",
    "text/ecmascript",
    "text/javascript",
    "text/javascript1.0",
    "text/javascript1.1",
    "text/javascript1.2",
    "text/javascript1.3",
    "text/javascript1.4",
    "text/javascript1.5",
    "text/jscript",
    "text/livescript",
    "text/x-ecmascript",
    "text/x-javascript",
];

/// What the browser makes of a `<script>` with these attributes ("prepare the
/// script element"): `"classic"`, `"module"`, `"importmap"` or
/// `"speculationrules"`, or `None` for one it does nothing with -- a data
/// block, a `nomodule` script, a handler for another event. `get` returns an
/// attribute's lowercased value.
fn script_kind<'a>(get: impl Fn(&str) -> Option<&'a str>) -> Option<&'static str> {
    let strip = |s: &'a str| s.trim_matches(|c: char| c.is_ascii_whitespace());
    let kind = match (get("type"), get("language")) {
        (Some(""), _) | (None, None | Some("")) => "text/javascript".to_string(),
        (Some(t), _) => strip(t).to_string(),
        (None, Some(l)) => format!("text/{l}"),
    };
    match kind.as_str() {
        "module" => return Some("module"),
        "importmap" => return Some("importmap"),
        "speculationrules" => return Some("speculationrules"),
        k if !JS_TYPES.contains(&k) => return None,
        _ => {}
    }
    if get("nomodule").is_some() {
        return None;
    }
    if let (Some(f), Some(e)) = (get("for"), get("event")) {
        if strip(f) != "window" || !matches!(strip(e), "onload" | "onload()") {
            return None;
        }
    }
    Some("classic")
}

/// The refusal for a point past which the parse is not one `read_page`
/// follows.
fn lost(place: &str) -> String {
    format!("cannot follow the page after {place}: how the browser parses from there is ambiguous")
}

/// Reads a page as the browser's HTML parser will, tag by tag. `Err(why)`:
/// why its hash would not prove the page, or why the extensions' pinned
/// policy could not run it (the rules are listed on
/// `unverifiable_subresource`). `Ok(open)`: nothing to refuse, `open` saying
/// the page ends inside an `<svg>`, `<math>` or `<select>`.
///
/// Text the browser never parses as markup is not read as markup, so an
/// honest page is not refused over strings in its own code: a comment is
/// skipped to where the tokenizer ends it, a CDATA section inside `<svg>` or
/// `<math>` to its `]]>`, and the body of `<script>`, `<style>`,
/// `<textarea>`, `<title>`, `<xmp>`, `<noembed>`, `<noframes>` and
/// `<noscript>` to its end tag (a `<noscript>` body is also read as a page
/// of its own, which is how a browser with scripting off reads it).
///
/// Each skip is right only while this is in step with the parser, and wrong
/// either way fails open: a skip the parser does not make hides markup the
/// browser runs, and text read as markup can open a quote that swallows the
/// real tags after it. So this follows the parser where it can, and where it
/// cannot say what the parser will do it refuses rather than guess:
/// - Inside `<svg>` or `<math>` a `<script>`'s `<` opens a tag and
///   `<script/>` closes itself, so the elements open there are tracked to the
///   end tag that closes them, and plain HTML is taken up again after it. A
///   script or style inside is refused (its text is markup there and cannot
///   be hashed as the browser reads it), and so is what leaves the simple
///   case: a tag that breaks out of foreign content, markup in an integration
///   point such as `<foreignObject>` or an SVG `<title>`, an end tag that
///   matches nothing open.
/// - Inside `<select>` the old and the new select parsers agree only on
///   options, so anything else in one is refused.
/// - A `<frameset>`'s parser ignores the tags whose bodies this would skip;
///   it is refused with the frames it exists to hold.
/// - A script holding `<!--` and then a script start tag can end later than
///   its first end tag (the double-escaped state), and is refused.
/// - A script that runs inside a `<template>`: its content is inert unless
///   the template declares a shadow root, and which end tag closes one is
///   not followed.
/// - A `<col>` inside a `<template>`: as the first element there it leaves
///   the template's parser ignoring every tag, the ones this would skip a
///   body for among them.
///
/// The JS port (`readPage` in core/verifier.js) is this walk, and also
/// collects what the extensions' policy pins, so a page accepted here is a
/// page they can pin. The two must refuse the same pages, and both must
/// stay in step with the browsers' parsers: tools/walk-fuzz.mjs checks each
/// on random pages. The port turns CRLF and CR into LF first, as the parser
/// does before a hash is taken; here they are left, since nothing below
/// tells a CR from an LF.
fn read_page(text: &str) -> Result<bool, String> {
    // ASCII-only lowercasing, so offsets stay aligned with the original.
    let hay = text.to_ascii_lowercase();
    let b = hay.as_bytes();
    // The elements open inside an <svg> or <math>, outermost first; empty
    // outside one.
    let mut foreign: Vec<&str> = Vec::new();
    let mut select = false;
    // How many <template>s are open.
    let mut templates = 0u32;
    let mut i = 0;
    while let Some(lt) = find_from(&hay, "<", i) {
        if hay[lt..].starts_with("<!--") {
            match comment_end(&hay, lt) {
                Some(end) => i = end,
                None => break,
            }
            continue;
        }
        if !foreign.is_empty() && text[lt..].starts_with("<![CDATA[") {
            match find_from(&hay, "]]>", lt) {
                Some(end) => i = end + 3,
                None => break,
            }
            continue;
        }
        let c = b.get(lt + 1).copied().unwrap_or(0);
        if !c.is_ascii_alphabetic() {
            if c == b'/' && b.get(lt + 2).is_some_and(u8::is_ascii_alphabetic) {
                // An end tag, its attributes tokenized like a start tag's, so
                // `</p title="> <!--">` ends after its closing quote.
                let name_end = tag_name_end(b, lt + 2);
                let name = &hay[lt + 2..name_end];
                let Some(tag) = parse_tag(&hay, name_end) else { break };
                i = tag.end + 1;
                if !foreign.is_empty() {
                    // It closes the nearest open element of its name; one
                    // that matches none is handled by the HTML around the
                    // <svg>.
                    match foreign.iter().rposition(|open| *open == name) {
                        Some(open) => foreign.truncate(open),
                        None => return Err(lost(&format!("</{name}> inside <svg> or <math>"))),
                    }
                } else if select {
                    match name {
                        "select" => select = false,
                        "option" | "optgroup" => {}
                        _ => return Err(lost(&format!("</{name}> inside <select>"))),
                    }
                } else if name == "template" {
                    templates = templates.saturating_sub(1);
                }
            } else if matches!(c, b'/' | b'!' | b'?') {
                // A doctype or bogus comment: it ends at its first `>`.
                match find_from(&hay, ">", lt + 1) {
                    Some(gt) => i = gt + 1,
                    None => break,
                }
            } else {
                // A stray `<` is text.
                i = lt + 1;
            }
            continue;
        }
        let name_end = tag_name_end(b, lt + 1);
        let name = &hay[lt + 1..name_end];
        // Every tag is tokenized to its real end, quoted values and all, so
        // its attribute text is never read as markup: `<div title="<script
        // src=x>">` is inert to the browser and must not block attestation.
        let Some(tag) = parse_tag(&hay, name_end) else {
            return Err(format!("<{name}> tag is never closed"));
        };
        i = tag.end + 1;
        // An attribute's value: lowercased, or as the page wrote it.
        let get = |n: &str| tag.value(n).map(|v| &hay[v]);
        let written = |n: &str| tag.value(n).map(|v| &text[v]);

        // What the pinned policy refuses, on any element.
        for (n, _) in &tag.attrs {
            if n.len() > 2 && n.starts_with("on") {
                return Err(format!(
                    "<{name} {n}=...> is an inline event handler, which the pinned policy refuses; \
                     attach it from a script"
                ));
            }
        }
        if get("style").is_some() {
            return Err(format!(
                "<{name} style=...> is an inline style attribute, which the pinned policy refuses; \
                 move it into a <style>"
            ));
        }
        for attr in ["href", "xlink:href", "action", "formaction"] {
            if let Some(why) = get(attr).and_then(|v| script_url(name, attr, v)) {
                return Err(why);
            }
        }
        match name {
            // No SRI mechanism exists for anything these load -- src, data,
            // or a whole srcdoc document -- so integrity= on them is a
            // promise nothing enforces. Refused outright.
            "iframe" | "frame" | "frameset" | "object" | "embed" => {
                return Err(format!(
                    "<{name}> loads content SRI cannot cover; inline the content instead"
                ));
            }
            // Re-roots every relative URL on the page, so each subresource
            // resolves to bytes no record attests.
            "base" if get("href").is_some() => {
                return Err("<base href=...> relocates every relative URL on the page".to_string());
            }
            "meta" => {
                if let Some(v) = get("http-equiv") {
                    if char_ref_free(name, "http-equiv", v)?.trim() == "refresh" {
                        return Err(
                            "<meta http-equiv=refresh> navigates away from the attested page"
                                .to_string(),
                        );
                    }
                }
            }
            "link" => {
                let rel = char_ref_free(name, "rel", get("rel").unwrap_or(""))?;
                let rels = || rel.split_ascii_whitespace();
                // The pinned policy pins styles by the hash of their text, and
                // Chrome takes no hash for an external stylesheet; a URL would
                // pin nothing once the markup can be altered.
                if get("href").is_some() && rels().any(|r| r == "stylesheet") {
                    return Err("<link rel=stylesheet> is an external stylesheet, which the \
                                pinned policy refuses; inline it as a <style>"
                        .to_string());
                }
                if get("href").is_some()
                    && rels().any(|r| r == "modulepreload")
                    && !written("integrity").is_some_and(integrity_enforceable)
                {
                    return Err("<link rel=modulepreload> has no enforceable integrity=".to_string());
                }
            }
            _ => {}
        }

        if !foreign.is_empty() {
            if matches!(name, "script" | "style") {
                return Err(format!(
                    "<{name}> inside <svg> or <math> cannot be pinned: its text is markup there"
                ));
            }
            if BREAKOUT.contains(&name) {
                return Err(lost(&format!("<{name}> inside <svg> or <math>")));
            }
            if tag.self_closing {
                continue;
            }
            if INTEGRATION.contains(&name) {
                // Its content is parsed as HTML; followed only while that is
                // text, so the next tag must be its own end tag.
                let Some(next) = find_from(&hay, "<", i) else { break };
                let own_end = hay[next..].strip_prefix("</").is_some_and(|r| r.starts_with(name))
                    && tag_name_end(b, next + 2) == next + 2 + name.len();
                if !own_end {
                    return Err(lost(&format!("markup in <{name}> inside <svg> or <math>")));
                }
            }
            foreign.push(name);
            continue;
        }
        if select {
            if !matches!(name, "option" | "optgroup" | "hr") {
                return Err(lost(&format!("<{name}> inside <select>")));
            }
            continue;
        }
        match name {
            "svg" | "math" => {
                if !tag.self_closing {
                    foreign.push(name);
                }
                continue;
            }
            "select" => {
                select = true;
                continue;
            }
            // The rest of the page is text.
            "plaintext" => break,
            "template" => {
                templates += 1;
                continue;
            }
            "col" if templates > 0 => return Err(lost("<col> inside <template>")),
            "script" | "style" | "textarea" | "title" | "xmp" | "noembed" | "noframes"
            | "noscript" => {}
            _ => continue,
        }

        // Raw text: the browser reads everything to the end tag as text.
        let Some(end) = raw_text_end(&hay, i, name) else {
            return Err(format!("<{name}> is never closed"));
        };
        let body = &hay[i..end];
        match name {
            "script" => {
                for attr in ["type", "language", "for", "event"] {
                    char_ref_free(name, attr, get(attr).unwrap_or(""))?;
                }
                let kind = script_kind(get);
                if get("src").is_some() {
                    // Asked of a data block too: a type misread as one would
                    // otherwise load unchecked.
                    if !written("integrity").is_some_and(integrity_enforceable) {
                        return Err("<script src=...> has no enforceable integrity= \
                                    (missing, empty, or not sha256/384/512-base64)"
                            .to_string());
                    }
                } else if kind == Some("module") {
                    // An inline module's import statements fetch files SRI
                    // cannot pin, from inside the attested bytes.
                    return Err("inline <script type=module> imports files SRI cannot cover; \
                                use a classic inline script or src= with integrity="
                        .to_string());
                }
                // Chrome loads the pages such rules name and runs their
                // scripts, on this origin and unasked (a prerender).
                if kind == Some("speculationrules") {
                    return Err("<script type=speculationrules> has the browser load pages \
                                no record covers"
                        .to_string());
                }
                // After a comment opener, a nested script start tag makes the
                // parser read past the first end tag (the double-escaped
                // state).
                let nested = |esc: usize| {
                    body[esc..].match_indices("<script").any(|(p, _)| {
                        body.as_bytes()
                            .get(esc + p + "<script".len())
                            .is_some_and(|c| c.is_ascii_whitespace() || matches!(c, b'/' | b'>'))
                    })
                };
                if body.find("<!--").is_some_and(nested) {
                    return Err("<script> holds a comment opener and then a script start tag: \
                                where it ends is ambiguous"
                        .to_string());
                }
                if kind.is_some() && templates > 0 {
                    return Err("<script> inside <template> cannot be pinned: \
                                whether it runs is ambiguous"
                        .to_string());
                }
            }
            "style" => {
                if let Some(why) = style_import(body) {
                    return Err(why);
                }
            }
            "noscript" => {
                // With scripting off the body is markup: read it as a page of
                // its own. One that ends inside an element this follows, or
                // in a comment, would run on past the end tag, where this
                // does not follow.
                if read_page(&text[i..end])? {
                    return Err("<noscript> ends inside an <svg>, <math> or <select>".to_string());
                }
                if body.rfind("<!--").is_some_and(|p| comment_end(body, p).is_none()) {
                    return Err("<noscript> holds a comment that runs past its end".to_string());
                }
            }
            _ => {}
        }
        i = end;
    }
    Ok(!foreign.is_empty() || select)
}

/// Why a served entrypoint's own bytes are not enough to verify the page, or
/// `None` if they are.
///
/// The registry attests exactly ONE blob -- the entrypoint, since
/// `attest::record_artifact` resolves path "" for the site -- so every file the entrypoint
/// *names* is fetched in a separate request that no attestation covers. Without
/// this check a hostile gateway serves the honest, correctly-hashing index.html
/// next to a malicious app.js, and a verifier comparing only the entrypoint
/// hash reports "verified" while attacker code runs. That is a false GREEN, the
/// one direction docs/ATTESTATION.md's doctrine forbids.
///
/// Two entrypoint shapes are honest, and this accepts exactly those: reference
/// nothing (inline it, so the attested bytes cover it), or declare `integrity`
/// on every reference, which the *browser* then enforces -- SRI covers the
/// subresources and the registry covers the document that names them, so the
/// pair is complete where either alone is not.
///
/// Deliberately conservative, and biased toward refusing:
/// - `<script src>` and `<link rel=modulepreload>` need an `integrity` value
///   the SRI spec actually parses -- presence alone leaves the browser
///   loading the file unchecked.
/// - `<iframe>`, `<frame>`, `<frameset>`, `<object>`, `<embed>` have no SRI
///   mechanism for anything they load (src, data, srcdoc), so they can never
///   be made verifiable and are refused outright, whatever their attributes.
/// - `<base href>` and `<meta http-equiv=refresh>` relocate the page or its
///   relative URLs to bytes no record attests, and are refused for the same
///   reason.
/// - An inline `<script type=module>` imports files no integrity can pin,
///   and a `<script type=speculationrules>` has Chrome load other pages of
///   the origin and run their scripts, unasked.
/// - A tag that never closes, a keyword value hiding behind a character
///   reference, or a body that is not UTF-8, is refused rather than skipped.
/// - What the extensions' pinned policy would refuse at run time, or could
///   not pin (docs/EXTENSION.md): it admits a page's own scripts and styles
///   by hash and nothing else, so a page holding these would publish and
///   then be stopped. Inline event handlers (`on...=`), `style=` attributes,
///   `javascript:` URLs, every external stylesheet (pinned or not: inline
///   it), `@import` in an inline `<style>`, and a script or style where
///   `read_page` cannot say what the browser will hash or run.
/// - An entrypoint that is XML (`.svg`, `.xhtml`). The page is read as HTML,
///   and XML has ways to load code that reading never sees: an
///   `<?xml-stylesheet?>` instruction (CSS, or an XSLT that rewrites the
///   whole document), an element or attribute under a namespace prefix
///   (`<h:script src>`, `x:href`), an entity or a default attribute from the
///   doctype. A page is `.html`; an `<svg>` can be inline in it.
///
/// A false refusal costs the operator one edit; a false accept costs a user
/// their funds. That asymmetry is the whole design.
///
/// NOT covered, stated rather than implied:
/// - Images, fonts, and media. SRI has no mechanism for them, so refusing them
///   would reject every real site. They cannot execute; a swapped image can
///   mislead the eye but not the machine.
/// - What attested or SRI-pinned JavaScript does at runtime. A markup scan
///   cannot follow `fetch()`, a worker, dynamic `import()`, or the import
///   chain of an integrity-pinned external module (import specifiers take no
///   integrity); those are issued by code the record or SRI already covers,
///   and auditing that code is the operator's job, not this scanner's. Under
///   the extensions the pinned policy still applies to that code, and
///   refuses some of it at run time (docs/EXTENSION.md lists what).
pub fn unverifiable_subresource(served_path: &str, body: &[u8]) -> Option<String> {
    // Gate on the entrypoint's file NAME, case-insensitively -- `index.HTML`
    // renders exactly like `index.html`. `set_site` can also point the root
    // at a blob directly; when that name has no extension at all there is no
    // evidence it is not a page, so it is read as one rather than skipped.
    // Known non-markup extensions stay exempt: a JSON or hex artifact holding
    // "<script" as data is verifiable as-is (see tests).
    let name = served_path.rsplit('/').next().unwrap_or(served_path);
    let ext = name.rsplit_once('.').map(|(_, ext)| ext.to_ascii_lowercase());
    match ext.as_deref() {
        Some(ext @ ("svg" | "xhtml")) => {
            return Some(format!(
                "a .{ext} entrypoint is XML, where a stylesheet instruction, a prefixed element \
                 or an entity can load code this scan (an HTML one) does not see; publish an \
                 .html page -- an <svg> can be inline in it"
            ));
        }
        Some("html" | "htm") | None => {}
        Some(_) => return None,
    }
    let Ok(text) = core::str::from_utf8(body) else {
        return Some("entrypoint is not valid UTF-8, so its references cannot be read".to_string());
    };
    read_page(text).err()
}

use ic_git_serve::content_type;

fn plain(status_code: u16, msg: &str) -> HttpResponse {
    crate::git_response(status_code, "text/plain", msg.as_bytes().to_vec())
}

/// The 404 for a repo with no site, as certified for every such repo at
/// once (certify.rs).
pub(crate) fn no_site() -> HttpResponse {
    expressed(plain(404, "no site configured for repo\n"))
}

fn not_in_bundle() -> HttpResponse {
    plain(404, "not found in site bundle\n")
}

/// What `serve` gives for a path the site does not answer: the one
/// response certified for every such path of the site (certify.rs), its
/// fallback page (`FALLBACK_PAGE`) or the 404.
pub(crate) fn miss(repo: &str) -> HttpResponse {
    match site_state(repo) {
        Ok((cfg, commit)) => missed(repo, &cfg, &commit),
        Err(res) => expressed(res),
    }
}

/// The site's answer at a miss: its fallback page, or the 404.
fn missed(repo: &str, cfg: &SiteConfig, commit: &store::Oid) -> HttpResponse {
    fallback(repo, cfg, commit).unwrap_or_else(|| expressed(not_in_bundle()))
}

/// The bundle's fallback page (`FALLBACK_PAGE`), answered with 200, where
/// it has one: a blob at the bundle's root no larger than one answer. Its
/// size is read before its content, so a page too large is refused
/// without being inflated, at every miss; and the last fallback answered
/// is kept (`FALLBACK`), so that the certifier, which asks at every path a
/// domain's site has (certify.rs `shadows`), and in order, reads a site's
/// page once for all its misses rather than once for each.
fn fallback(repo: &str, cfg: &SiteConfig, commit: &store::Oid) -> Option<HttpResponse> {
    let path = in_bundle(cfg, FALLBACK_PAGE);
    let oid = object::oid_at_path(commit, &path).ok()?;
    let key = (repo.to_string(), *commit, path, oid);
    if let Some(res) = FALLBACK.with(|f| f.borrow().as_ref().filter(|(k, _)| *k == key).map(|(_, res)| res.clone())) {
        return res;
    }
    let res = store::get_object_stored(&oid)
        .filter(|o| o.object_type == ObjectType::Blob && o.size as usize <= MAX_BODY)
        .map(|o| {
            #[cfg(test)]
            FALLBACK_READS.with(|n| n.set(n.get() + 1));
            answer(repo, commit, key.2.clone(), o.content(), oid, 0).0
        });
    FALLBACK.with(|f| *f.borrow_mut() = Some((key, res.clone())));
    res
}

/// What a site's fallback answer is a function of: its repo, the commit
/// served, the page's location in the commit's tree and its blob.
type FallbackKey = (String, store::Oid, String, store::Oid);

thread_local! {
    /// The last fallback answered (`fallback`), with what it is a
    /// function of: an object is never other than its id says, so the
    /// answer stands for as long as the key does.
    static FALLBACK: std::cell::RefCell<Option<(FallbackKey, Option<HttpResponse>)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// The fallback pages read whole, for the tests.
    static FALLBACK_READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// What a site is serving from, or the 404 that says why not.
fn site_state(repo: &str) -> Result<(SiteConfig, store::Oid), HttpResponse> {
    let Some(cfg) = get_config(repo) else {
        return Err(plain(404, "no site configured for repo\n"));
    };
    match served_commit(repo) {
        Ok(c) => Ok((cfg, c)),
        Err(why) => Err(plain(404, &format!("{why}\n"))),
    }
}

/// The blob `serve` answers with.
struct Resolved {
    /// Its tree location (site root prefix and index.html fallback applied).
    path: String,
    body: Vec<u8>,
    oid: store::Oid,
    /// The request named a directory, and this is its index.html.
    index: bool,
}

/// The blob `serve` would return for `path`, given an already-resolved commit and
/// config. One walk from the root -- a blob serves directly; a
/// directory (including "" for the bundle root) serves the index.html inside.
fn resolve_blob(commit: &store::Oid, cfg: &SiteConfig, path: &str) -> Option<Resolved> {
    let full = in_bundle(cfg, path);
    match object::node_at_path_oid(commit, &full) {
        Ok((oid, ObjectType::Blob, body)) => Some(Resolved { path: full, body, oid, index: false }),
        Ok((_, ObjectType::Tree, tree)) => object::tree_entries(&tree)
            .ok()
            .and_then(|es| es.into_iter().find(|e| e.name == b"index.html"))
            .filter(|e| !object::is_gitlink_mode(&e.mode))
            .and_then(|e| store::get_object_parsed(&e.oid).map(|(ty, body)| (e.oid, ty, body)))
            .and_then(|(oid, ty, body)| {
                let path = if full.is_empty() {
                    "index.html".to_string()
                } else {
                    format!("{full}/index.html")
                };
                (ty == ObjectType::Blob).then_some(Resolved { path, body, oid, index: true })
            }),
        _ => None,
    }
}

/// `path`'s location in the commit's tree: under the site's root.
fn in_bundle(cfg: &SiteConfig, path: &str) -> String {
    let rel = path.trim_matches('/');
    match (cfg.root.is_empty(), rel.is_empty()) {
        (true, _) => rel.to_string(),
        (false, true) => cfg.root.clone(),
        (false, false) => format!("{}/{rel}", cfg.root),
    }
}

/// One URL of a site's bundle: the sub-path `serve` takes for it, and
/// the blob that answers there.
pub(crate) struct Page {
    pub sub: String,
    /// The blob's location in the commit's tree, as the walk of the
    /// bundle met it.
    path: String,
    oid: store::Oid,
}

impl Page {
    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    pub(crate) fn oid(&self) -> &store::Oid {
        &self.oid
    }
}

/// What a site answers at: the commit it serves and every URL of the
/// bundle, from one walk of its trees.
pub(crate) struct Bundle {
    /// `None` when the site serves nothing.
    commit: Option<store::Oid>,
    pub pages: Vec<Page>,
}

impl Bundle {
    /// The commit the site serves, `None` when it serves nothing.
    pub(crate) fn commit(&self) -> Option<store::Oid> {
        self.commit
    }

    /// What `serve` answers at a page, and the blob it answers with:
    /// `served`, without its walk from the commit down to the file, which
    /// the walk of the bundle has made already for every page at once.
    /// One blob read where `served` reads the commit and each tree on the
    /// way again; a directory of 2,000 files was read 2,000 times. Where
    /// the entry is no blob (a tree no git writes), `served` is asked, as
    /// it was for every page. A blob answered in chunks (`CHUNK`) has an
    /// answer for each chunk, in order, from one read of it; one past
    /// `MAX_FILE` is answered 413 without being inflated.
    pub fn answers(&self, repo: &str, page: &Page) -> (Vec<HttpResponse>, Option<store::Oid>) {
        if let Some(commit) = &self.commit {
            let stored = store::get_object_stored(&page.oid).filter(|o| o.object_type == ObjectType::Blob);
            if stored.as_ref().is_some_and(|o| o.size as usize > MAX_FILE) {
                return (vec![too_big()], None);
            }
            if let Some(body) = stored.map(|o| o.content()) {
                let n = chunks_of(body.len());
                if n > 1 {
                    let all = (0..n).map(|i| chunk_answer(repo, commit, &page.path, &body, i)).collect();
                    return (all, Some(page.oid));
                }
                let (res, blob) = answer(repo, commit, page.path.clone(), body, page.oid, 0);
                return (vec![res], blob);
            }
        }
        let (res, blob) = served(repo, &page.sub);
        (vec![res], blob)
    }
}

/// The URLs a site answers at, as `serve` takes them: "" for the root,
/// each blob of the bundle, and each directory holding an index.html
/// with and without its trailing slash; in tree order, so the count is
/// the same every time. None when the site serves nothing (no config, no
/// commit: every path is the one miss). `Err` past `cap` of them, and
/// past the bounds of the walk (`BUNDLE_DIRS`, `tree_walk`): it runs in
/// the message that changed the site and in the rebuild after an
/// upgrade, and a tree that names a directory at many paths would
/// otherwise be walked there for as long as it doubles.
pub(crate) fn bundle(repo: &str, cap: usize) -> Result<Bundle, ()> {
    let Ok((cfg, commit)) = site_state(repo) else {
        return Ok(Bundle { commit: None, pages: Vec::new() });
    };
    let mut pages = Vec::new();
    match object::node_at_path_oid(&commit, &cfg.root) {
        Ok((oid, ObjectType::Blob, _)) => pages.push(Page { sub: String::new(), path: cfg.root.clone(), oid }),
        Ok((oid, ObjectType::Tree, _)) => {
            let bounds = tree_walk::Bounds { dirs: BUNDLE_DIRS, bytes: tree_walk::TREE_BYTES };
            let mut walker = tree_walk::Walker::new(store::get_object_stored, bounds);
            walk_bundle(&mut walker, &oid, 0, &cfg.root, "", &mut pages, cap)?
        }
        _ => {}
    }
    Ok(Bundle { commit: Some(commit), pages })
}

/// How many directories a walk of a bundle opens, each time it opens one:
/// twice the certifier's cap of files (`certify::SITE_FILE_CAP`), and what
/// a diff opens (`api::DIFF_LIMITS`). A site in more directories than
/// that is past its cap, as one of more files is.
pub const BUNDLE_DIRS: usize = 4_000;

/// `root` is the site's root in the commit's tree, `prefix` the
/// directory under it, at `depth`: a page's sub-path is from the one,
/// its tree location from both.
fn walk_bundle<L: Fn(&store::Oid) -> Option<store::StoredObject>>(
    walker: &mut tree_walk::Walker<L>,
    tree: &store::Oid,
    depth: usize,
    root: &str,
    prefix: &str,
    out: &mut Vec<Page>,
    cap: usize,
) -> Result<(), ()> {
    let entries = match walker.open(tree, depth) {
        Ok(tree_walk::Opened::Tree(entries)) => entries,
        // No tree, or one that is not in git's form: no directory, as
        // to `serve`, which finds no path through it (`oid_at_path`).
        Ok(tree_walk::Opened::Not(_)) => return Ok(()),
        Err(_) => return Err(()),
    };
    let located = |rel: &str| match (root.is_empty(), rel.is_empty()) {
        (true, _) => rel.to_string(),
        (false, true) => root.to_string(),
        (false, false) => format!("{root}/{rel}"),
    };
    let index = entries.iter().any(|e| e.name == b"index.html" && e.mode != "40000");
    // The entry `serve` takes for the directory: the first of the name,
    // whatever it is, but a submodule's, which is no object of this repo.
    if let Some(e) = entries.iter().find(|e| e.name == b"index.html").filter(|e| index && !object::is_gitlink_mode(&e.mode)) {
        let dir = located(prefix);
        let path = if dir.is_empty() { "index.html".to_string() } else { format!("{dir}/index.html") };
        if !prefix.is_empty() {
            out.push(Page { sub: prefix.to_string(), path: path.clone(), oid: e.oid });
            out.push(Page { sub: format!("{prefix}/"), path, oid: e.oid });
        } else {
            out.push(Page { sub: String::new(), path, oid: e.oid });
        }
    }
    // A path finds an entry by its name. A tree opened here is in git's
    // form (`tree_walk`), so each name is there once and is one a path
    // can spell; what is skipped below is in no such tree, and is kept
    // so that this walk and `serve` would still agree if one were.
    let mut seen = std::collections::BTreeSet::new();
    for e in &entries {
        let Ok(name) = std::str::from_utf8(&e.name) else { continue };
        let found = seen.insert(name) && !name.is_empty() && !name.contains('/');
        if !found || object::is_gitlink_mode(&e.mode) {
            continue;
        }
        // A path no longer than a walk names: one past it is past the
        // walk's bounds, as a directory too many is.
        if prefix.len() + 1 + name.len() > tree_walk::MAX_PATH {
            return Err(());
        }
        let rel = if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
        if e.mode == "40000" {
            walk_bundle(walker, &e.oid, depth + 1, root, &rel, out, cap)?;
        } else {
            out.push(Page { path: located(&rel), oid: e.oid, sub: rel });
        }
        if out.len() > cap {
            return Err(());
        }
    }
    Ok(())
}

/// How far back from the tip `advance` looks for the newest approved commit,
/// and, past that walk, how many more commits one `advance` may load to
/// check where a commit stands (`step`). It runs in update calls (a vote,
/// a push, a policy change), never in a site request, so it can afford a
/// long walk, but a bounded one: a ballot's write is followed by it, and
/// a trap would undo the ballot. Past it, what is served stays:
/// unapproved pushes on top of an approved commit do not take it down,
/// however many.
pub const APPROVAL_WALK: usize = 10_000;

/// What a votes-gated repo serves and deploys (META key `served:{repo}`).
/// Absent while the repo requires no votes. `commit` is `None` when no
/// commit is approved.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
struct Served {
    commit: Option<String>,
    /// The commits the site moved forward to, newest first, at most
    /// `SERVED_LINE`: what a withdrawn approval falls back through
    /// (`fall_back`). Kept while nothing is served, so the site comes back
    /// only forward of where it was. A record from before it has none,
    /// and its `commit` stands for it.
    #[serde(default)]
    line: Vec<String>,
    /// The line lost its oldest commits to `SERVED_LINE`: nothing before
    /// the oldest it kept is fallen back to, since only the line says what
    /// the site stood on.
    #[serde(default)]
    cut: bool,
    /// Deploy-branch tips known to descend from the newest commit on the
    /// line, newest first, at most `SERVED_TIPS`: the tip when the site
    /// moved there, and each tip a push moved the branch to from one of
    /// them, which the push's own fast-forward check proved (`pushed`).
    /// An approved commit that is one, or leads to one, is a step forward
    /// however far the pushes went.
    #[serde(default)]
    tips: Vec<String>,
}

/// How many of the commits a votes-gated site moved forward to it keeps:
/// how many a withdrawal can fall back through.
pub const SERVED_LINE: usize = 64;
/// How many deploy-branch tips past the newest of them it keeps.
pub const SERVED_TIPS: usize = 64;

/// Why a repo whose approvals the authority never wrote serves nothing.
pub const AWAITING_AUTHORITY: &str = "the authority has not yet said which commits of this repo may be served";

fn served_key(repo: &str) -> String {
    format!("served:{repo}")
}

/// Does the repo require votes, so that what it serves and deploys is the
/// recorded approved commit rather than the tip? Read from the approvals
/// mirror (mirror.rs), as everything here that depends on votes is.
pub fn gated(repo: &str) -> bool {
    crate::mirror::approved(repo).is_some()
}

fn tip_of(repo: &str) -> Result<store::Oid, &'static str> {
    let branch = store::head_target(repo).ok_or("no such repo")?;
    store::get_ref(repo, &branch).ok_or("deploy branch has no commits")
}

/// Recompute what a repo serves after anything that can change it: a
/// ballot, the threshold, the voter set, the owner, or a push. Returns the
/// commit the app should now be deployed at, when that moved, so the caller
/// queues its deploy and the app follows the site.
///
/// With votes required: the newest commit within `APPROVAL_WALK` first
/// parents of the tip that has reached the threshold -- but only forward
/// (`step`): a push never takes the site back to an older approved
/// commit. Only a commit on the branch qualifies: deleting the branch, or
/// replacing it with history the voters never approved, takes the site
/// down rather than leaving an off-branch commit live. First parents only:
/// approvals on history a merge brought in through its second parent are
/// not seen.
///
/// With no votes required the tip is served and deploys on push. Leaving
/// the gated regime returns the tip once, since pushes held for approval
/// never deployed it.
pub fn advance(repo: &str) -> Option<store::Oid> {
    let moved = advance_served(repo);
    // Whatever moved, or did not, what the site answers is recomputed
    // from the state of now: a push changes an open site's every page
    // without moving anything here.
    crate::certify::site_changed(repo);
    moved
}

fn advance_served(repo: &str) -> Option<store::Oid> {
    if !crate::mirror::approvals_written(repo) {
        return None;
    }
    let key = served_key(repo);
    let prev: Option<Served> = crate::kv::get_json(&key);
    let Some(approved) = crate::mirror::approved(repo) else {
        let prev = prev?;
        crate::kv::set_json(&key, &Option::<Served>::None);
        let tip = tip_of(repo).ok()?;
        return (prev.commit != Some(store::oid_hex(&tip))).then_some(tip);
    };
    let prev = prev.unwrap_or_default();
    let mut stand = Stand::of(&prev);
    let tip = tip_of(repo).ok();
    let found = tip.and_then(|tip| newest_approved(tip, &approved));
    let next = step(&mut stand, found, tip, &approved);
    let now = stand.record(next);
    let moved = now.commit != prev.commit;
    crate::kv::set_json(&key, &Some(now));
    next.filter(|_| moved)
}

/// A push moved the deploy branch from `old` to `new`, which its
/// fast-forward check proved descends from `old`. When `old` is a tip
/// known to descend from the newest commit the site moved to, so is
/// `new` (`Served::tips`).
pub fn pushed(repo: &str, old: &store::Oid, new: &store::Oid) {
    if !gated(repo) {
        return;
    }
    let key = served_key(repo);
    let Some(mut served) = crate::kv::get_json::<Served>(&key) else { return };
    let new = store::oid_hex(new);
    if !served.tips.contains(&store::oid_hex(old)) || served.tips.contains(&new) {
        return;
    }
    served.tips.insert(0, new);
    served.tips.truncate(SERVED_TIPS);
    crate::kv::set_json(&key, &Some(served));
}

/// The newest approved commit among `from` and its first parents, within
/// the walk.
fn newest_approved(from: store::Oid, approved: &crate::mirror::Approved) -> Option<store::Oid> {
    crate::graph::first_parents(from).take(APPROVAL_WALK).find(|c| approved.contains(c))
}

/// A `Served` record with its commits read, for `step`.
struct Stand {
    line: Vec<store::Oid>,
    cut: bool,
    tips: Vec<store::Oid>,
}

impl Stand {
    fn of(served: &Served) -> Stand {
        let oids = |hexes: &[String]| hexes.iter().filter_map(|h| store::parse_oid(h).ok()).collect();
        let line = if served.line.is_empty() { served.commit.as_slice() } else { served.line.as_slice() };
        Stand { line: oids(line), cut: served.cut, tips: oids(&served.tips) }
    }

    fn record(&self, commit: Option<store::Oid>) -> Served {
        let hexes = |oids: &[store::Oid]| oids.iter().map(store::oid_hex).collect();
        Served { commit: commit.as_ref().map(store::oid_hex), line: hexes(&self.line), cut: self.cut, tips: hexes(&self.tips) }
    }

    /// The line starts at `found`, on the branch whose tip is `tip`.
    fn start(&mut self, found: Option<store::Oid>, tip: store::Oid) -> Option<store::Oid> {
        self.line = found.into_iter().collect();
        self.cut = false;
        self.tips = found.map(|_| tip).into_iter().collect();
        found
    }

    /// The site moved forward to `c`, on the tip's first parents.
    fn moved(&mut self, c: store::Oid, tip: store::Oid) {
        self.line.insert(0, c);
        if self.line.len() > SERVED_LINE {
            self.line.truncate(SERVED_LINE);
            self.cut = true;
        }
        self.tips = vec![tip];
    }

    /// `tip` is known to descend from the newest commit on the line.
    fn saw(&mut self, tip: store::Oid) {
        if !self.tips.contains(&tip) {
            self.tips.insert(0, tip);
            self.tips.truncate(SERVED_TIPS);
        }
    }
}

/// What a votes-gated repo serves next, given where it stands (`Stand`)
/// and `found`, the newest approved commit on the tip's first parents.
///
/// The tip's first parents are the pusher's to draw: a merge whose first
/// parent is an old approved commit and whose second is the tip (`git
/// merge -s ours`, from the old commit) is a fast-forward any writer may
/// push, and the line then leads to the old commit. So `found` is served
/// only forward: when it is the newest commit the site moved to, or
/// descends from it -- it is, or leads to, a tip known to (`Served::tips`)
/// -- and it then joins the line. Otherwise the site falls back through
/// what it served (`fall_back`): a push never moves it but forward, and
/// what a withdrawal, a raised threshold or a changed voter set falls back
/// to is fixed by the commits it served, whose history no later push
/// changes.
///
/// With no branch nothing is served, and the line is kept. Once the branch
/// no longer holds the newest commit on the line at all (history replaced
/// other than by a push, which only fast-forwards), the line starts again
/// from what the tip's walk found, as for a repo that served nothing.
/// The checks past the tip's walk share one `APPROVAL_WALK`, and the
/// fallback has its own; a check that runs out is no move, and a branch
/// not seen to be replaced is held.
fn step(
    stand: &mut Stand,
    found: Option<store::Oid>,
    tip: Option<store::Oid>,
    approved: &crate::mirror::Approved,
) -> Option<store::Oid> {
    use crate::graph::leads_to;
    let tip = tip?;
    let Some(&top) = stand.line.first() else {
        return stand.start(found, tip);
    };
    let mut budget = APPROVAL_WALK;
    let known = |stand: &Stand| -> std::collections::BTreeSet<store::Oid> { stand.tips.iter().copied().chain([top]).collect() };
    // Does the branch still hold the line? The tip is a known tip, or
    // leads to one. Out of walk it is held; and a record from before tips
    // were kept, whose branch only pushes have moved since it served its
    // commit, takes its tip as descending from it.
    if !known(stand).contains(&tip) {
        match leads_to(tip, &known(stand), &mut budget) {
            Some(true) => stand.saw(tip),
            Some(false) => return stand.start(found, tip),
            None if stand.tips.is_empty() => stand.saw(tip),
            None => {}
        }
    }
    if let Some(c) = found {
        let known = known(stand);
        if known.contains(&c) || leads_to(c, &known, &mut budget) == Some(true) {
            if c == top {
                stand.saw(tip);
            } else {
                stand.moved(c, tip);
            }
            return found;
        }
    }
    let mut next = None;
    fall_back(&stand.line, stand.cut, |c| {
        let hit = approved.contains(&c);
        next = next.or(hit.then_some(c));
        hit
    });
    next
}

/// What a withdrawn approval falls back through, in order, each handed to
/// `take` until `take` says stop: each commit the site moved forward to,
/// newest first, and after each the commits between it and the one
/// before it on its first parents -- only when its first parents do lead
/// to that one, since a merge's first parent is the pusher's to choose,
/// and every commit on that path then descends from the older one. After
/// the oldest, its own first parents, unless the line was cut.
///
/// The paths share one `APPROVAL_WALK`, each walking no more than its
/// even share of what is left, so that a path a merge sends off down old
/// history is given up without taking the walk the older ones need.
fn fall_back(line: &[store::Oid], cut: bool, mut take: impl FnMut(store::Oid) -> bool) {
    let mut left = APPROVAL_WALK;
    let mut paths = line.len().saturating_sub(usize::from(cut));
    for (i, &at) in line.iter().enumerate() {
        if take(at) {
            return;
        }
        let before = line.get(i + 1);
        if before.is_none() && cut {
            return;
        }
        let mut share = left / paths.max(1);
        paths = paths.saturating_sub(1);
        let mut path = Vec::new();
        let mut whole = before.is_none();
        for c in crate::graph::first_parents(at).skip(1) {
            if Some(&c) == before {
                whole = true;
                break;
            }
            if share == 0 {
                break;
            }
            share -= 1;
            left -= 1;
            path.push(c);
        }
        if !whole {
            continue;
        }
        for c in path {
            if take(c) {
                return;
            }
        }
    }
}

/// What a withdrawal on `repo` can fall back to, in the order it does and
/// with the same walk (`fall_back`), each with its rank: how many approved
/// commits come before it in that order. What the site serves, or would
/// fall back to first, is 0; no two approved commits share a rank, so no
/// run of approvals behind it can outrank it, however the history between
/// them is drawn. Nothing for a repo that requires no votes. What the
/// authority keeps counted (graph.rs, `standings`).
pub fn fallbacks(repo: &str, mut take: impl FnMut(store::Oid, u32) -> bool) {
    let Some(approved) = crate::mirror::approved(repo) else { return };
    let Some(served) = crate::kv::get_json::<Served>(&served_key(repo)) else { return };
    let stand = Stand::of(&served);
    let mut rank = 0u32;
    fall_back(&stand.line, stand.cut, |c| {
        let stop = take(c, rank);
        if approved.contains(&c) {
            rank += 1;
        }
        stop
    });
}

fn recorded_if_approved(served: &Served, approved: &crate::mirror::Approved) -> Option<store::Oid> {
    let oid = store::parse_oid(served.commit.as_deref()?).ok()?;
    approved.contains(&oid).then_some(oid)
}

/// The commit a site serves. With no votes required (the default, and every
/// legacy repo) that is the deploy-branch tip. With votes required it is the
/// commit `advance` last recorded, re-checked on every request against the
/// approvals mirror, which the authority updates with each ballot, so a
/// withdrawn approval can never be served; an unapproved push is not
/// served, and the last approved commit stays up.
///
/// A repo whose approved set the authority never wrote serves nothing:
/// whether it requires votes is the authority's to say, and until it has,
/// the tip may be a commit the voters never approved (step 16.4).
pub fn served_commit(repo: &str) -> Result<store::Oid, &'static str> {
    if !crate::mirror::approvals_written(repo) {
        return Err(AWAITING_AUTHORITY);
    }
    let Some(approved) = crate::mirror::approved(repo) else {
        return tip_of(repo);
    };
    crate::kv::get_json::<Served>(&served_key(repo))
        .and_then(|s| recorded_if_approved(&s, &approved))
        .ok_or("no approved commit on the site branch")
}

/// What a verifier attests for `path` (site root when `path` is ""): the
/// served commit (`served_commit`), the served blob's tree location, and its
/// raw bytes -- exactly what `serve` would return as the body. `None` mirrors
/// the cases `serve` turns into a 404. Used by the registry publisher so the attested bytes are byte-
/// identical to what the network serves.
pub fn resolve_entry(repo: &str, path: &str) -> Option<(store::Oid, String, Vec<u8>)> {
    let cfg = get_config(repo)?;
    let commit = served_commit(repo).ok()?;
    let r = resolve_blob(&commit, &cfg, path)?;
    Some((commit, r.path, r.body))
}

/// The repo and sub-path a URL path under `/site` names, as `serve` takes
/// them: `/site` and `/site/` name the empty repo, `/site/<repo>` its
/// root, `/site/<repo>/<sub>` the rest. `None` off `/site`. One parse for
/// the routers and for the certifier's shadows (certify.rs), so what is
/// certified at such a path is what is served there. One slash is taken
/// after `/site`, as the certification tree splits a path: `/site//<repo>`
/// names the empty repo too, which has no site, and not `<repo>`, whose
/// entries the gateway would not take for that path.
pub fn site_path(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/site").filter(|r| r.is_empty() || r.starts_with('/'))?;
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    Some(rest.split_once('/').unwrap_or((rest, "")))
}

/// The sub-path a URL path names at a site's own domain, as `serve` takes
/// it: one leading slash off, so `//x` keeps its empty component and is
/// the miss the certifier holds for it, as `/site/<repo>//x` is.
pub fn domain_path(path: &str) -> &str {
    path.strip_prefix('/').unwrap_or(path)
}

/// GET /site/<repo>/<path>. `path` is "" for the root, a blob's path, or
/// a directory's with or without its trailing slash.
pub fn serve(repo: &str, path: &str) -> HttpResponse {
    served(repo, path).0
}

/// `serve`, for the chunk a request asks for (`chunk_asked`).
pub fn serve_chunk(repo: &str, path: &str, chunk: usize) -> HttpResponse {
    served_chunk(repo, path, chunk).0
}

/// GET at one of a site's own domains: `serve`'s answer, or, at every
/// path of a site with more pages than are certified at its domains
/// (certify.rs `too_large_at_domains`), `too_large`. A domain serves only
/// what the verifying gateway can check, and the gateway checks every
/// answer there: a site's page with no entry is refused, and a domain
/// has no raw host to read it at.
pub fn serve_at_domain(repo: &str, path: &str) -> HttpResponse {
    serve_at_domain_chunk(repo, path, 0)
}

/// `serve_at_domain`, for the chunk a request asks for (`chunk_asked`).
pub fn serve_at_domain_chunk(repo: &str, path: &str, chunk: usize) -> HttpResponse {
    if crate::certify::too_large_at_domains(repo) {
        return too_large(repo);
    }
    // A file of the site where a canister answers for itself is no page
    // at a domain (certify.rs `advance` makes it no entry there): the
    // site's miss, which is what is certified for the path.
    if ic_git_serve::host::reserved(path) {
        return miss(repo);
    }
    serve_chunk(repo, path, chunk)
}

/// The one answer, at every path, of the domains of a site too large to
/// be certified at them, as certified there (certify.rs `refuse`): the
/// pages of a site past `certify::SITE_FILE_CAP`, or past
/// `certify::DOMAIN_ENTRY_CAP` with all its domains, are served at the
/// canister's raw host only.
pub(crate) fn too_large(repo: &str) -> HttpResponse {
    expressed(plain(
        404,
        &format!("this site has more pages than its domains are certified for; it is served at /site/{repo}/ on the canister's raw host\n"),
    ))
}

/// The Content-Security-Policy every answer of the canister host's
/// `/site` family carries, certified with it (certify.rs). Every site
/// there is at one origin, the canister's host, with every other site
/// and with the canister's own pages; sandboxed, without
/// `allow-same-origin`, each page has an origin of its own that no other
/// page shares, so no tenant's script reaches another site's pages, its
/// storage or the keys kept in it (audit 2026-12-05, H3b). What a page
/// gives up there: cookies, local storage, IndexedDB and service
/// workers, a wallet or Internet Identity that asks for the page's
/// origin, and `history.pushState` to another path. A site that needs
/// them has them at a domain of its own (docs/TENANCY.md, "Custom
/// domains"), whose origin is the site's and is not sandboxed. Scripts,
/// forms, dialogs, downloads and popups run; a popup is opened outside
/// the sandbox, and a site page it opens carries its own. The
/// extensions keep the same directive in the policies they pin
/// (extension/background.js, extension-firefox/background.js).
pub const SITE_SANDBOX: &str =
    "sandbox allow-scripts allow-forms allow-modals allow-popups allow-popups-to-escape-sandbox allow-downloads";

/// The answer at a URL of the canister host's `/site` family: `serve`'s,
/// except at `/site/<repo>` itself, the root with no trailing slash
/// (`serve_bare`).
pub fn serve_url(path: &str) -> Option<HttpResponse> {
    serve_url_chunk(path, 0)
}

/// `serve_url`, for the chunk a request asks for (`chunk_asked`).
pub fn serve_url_chunk(path: &str, chunk: usize) -> Option<HttpResponse> {
    let (repo, sub) = site_path(path)?;
    Some(sandboxed(if sub.is_empty() && !path.ends_with('/') { serve_bare(repo) } else { serve_chunk(repo, sub, chunk) }))
}

/// `res` as the canister host's `/site` family answers it: with the
/// sandbox (`SITE_SANDBOX`). The certifier makes its entries there from
/// the same function (certify.rs).
pub(crate) fn sandboxed(mut res: HttpResponse) -> HttpResponse {
    res.headers.push(("Content-Security-Policy".to_string(), SITE_SANDBOX.to_string()));
    res
}

/// GET /site/<repo>, no trailing slash: wherever the site's root answers
/// with a blob of its bundle, a redirect to `/site/<repo>/`, and the miss
/// (or the refusal) the root has otherwise. The root is never answered
/// at the bare URL, whose directory is `/site/`, the directory of every
/// site here: a script served there could be registered as a service
/// worker for all of them (a site whose root is `sw.js`), and a page's
/// relative URLs would name other repos' sites (`app.js` resolves to
/// `/site/app.js`, the root of a repo by that name). A browser does not
/// register a service worker from behind a redirect.
pub fn serve_bare(repo: &str) -> HttpResponse {
    match served(repo, "") {
        (_, Some(_)) => to_root(repo),
        (res, None) => res,
    }
}

/// The redirect from `/site/<repo>` to its root, as certified there.
pub(crate) fn to_root(repo: &str) -> HttpResponse {
    let to = format!("/site/{repo}/");
    let mut res = crate::git_response(308, "text/plain; charset=utf-8", format!("{to}\n").into_bytes());
    res.headers.push(("Location".to_string(), to));
    expressed(res)
}

/// `serve`, and the blob it answered with, for the certifier's body
/// hashes (certify.rs).
pub(crate) fn served(repo: &str, path: &str) -> (HttpResponse, Option<store::Oid>) {
    served_chunk(repo, path, 0)
}

/// `served`, for a chunk (`chunk_asked`). A miss is no blob of the bundle
/// whatever it answers with, the fallback page among them: `None`, as
/// `serve_bare` and the certifier read it.
fn served_chunk(repo: &str, path: &str, chunk: usize) -> (HttpResponse, Option<store::Oid>) {
    let (cfg, commit) = match site_state(repo) {
        Ok(s) => s,
        Err(res) => return (expressed(res), None),
    };
    // One URL, one answer: an empty component, or a slash after a file,
    // is a miss, so that the certified set is exactly the bundle's files
    // and directories.
    if path.starts_with('/') || path.contains("//") {
        return (missed(repo, &cfg, &commit), None);
    }
    let dir = path.ends_with('/');
    let Some(r) = resolve_blob(&commit, &cfg, path).filter(|r| r.index || !dir) else {
        return (missed(repo, &cfg, &commit), None);
    };
    answer(repo, &commit, r.path, r.body, r.oid, chunk)
}

/// The answer with a blob of the bundle: `served`'s, and the certifier's
/// for a page of the bundle it walked (`Bundle::answers`), so that what is
/// certified at a URL is what is served there.
fn answer(repo: &str, commit: &store::Oid, path: String, body: Vec<u8>, oid: store::Oid, chunk: usize) -> (HttpResponse, Option<store::Oid>) {
    if body.len() > MAX_FILE {
        return (too_big(), None);
    }
    if body.len() > MAX_BODY {
        let chunk = if chunk < chunks_of(body.len()) { chunk } else { 0 };
        return (chunk_answer(repo, commit, &path, &body, chunk), Some(oid));
    }
    (provenance(crate::git_response(200, content_type(&path), body), repo, commit, path), Some(oid))
}

/// The answer for a blob past `MAX_FILE`.
fn too_big() -> HttpResponse {
    expressed(plain(413, &format!("file exceeds the largest a site serves, {MAX_FILE} bytes\n")))
}

/// One chunk of a blob past `MAX_BODY`: status 206, the chunk, and its
/// place in the whole (`Content-Range`, which is certified: the gateway
/// places the chunk's bytes by it).
fn chunk_answer(repo: &str, commit: &store::Oid, path: &str, body: &[u8], chunk: usize) -> HttpResponse {
    let span = ic_git_serve::chunk_span(body.len(), chunk);
    let res = ic_git_serve::file_answer(path, body.len(), chunk, body[span].to_vec());
    provenance(res, repo, commit, path.to_string())
}

/// The provenance binding a verifier checks against the registry, and the
/// expression. Path is the actual location in the commit tree (site root
/// and index.html applied), so `git show <commit>:<path>` reproduces the
/// body, whole or chunk by chunk.
fn provenance(res: HttpResponse, repo: &str, commit: &store::Oid, path: String) -> HttpResponse {
    expressed(ic_git_serve::provenance(res, repo, &store::oid_hex(commit), path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ObjectType;

    /// Commit index.html + app/main.js into a fresh repo and serve them.
    #[test]
    fn serves_committed_bundle_with_provenance_headers() {
        store::create_repo("web").unwrap();
        crate::mirror::ungated_for_tests("web");
        let index = store::put_object(ObjectType::Blob, b"<h1>hi</h1>");
        let js = store::put_object(ObjectType::Blob, b"console.log(1)");

        let mut app = Vec::new();
        app.extend_from_slice(b"100644 main.js\0");
        app.extend_from_slice(js.as_slice());
        let app_tree = store::put_object(ObjectType::Tree, &app);

        let mut root = Vec::new();
        root.extend_from_slice(b"40000 app\0");
        root.extend_from_slice(app_tree.as_slice());
        root.extend_from_slice(b"100644 index.html\0");
        root.extend_from_slice(index.as_slice());
        let root_tree = store::put_object(ObjectType::Tree, &root);

        let commit = format!(
            "tree {}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\nmsg\n",
            store::oid_hex(&root_tree)
        );
        let commit_oid = store::put_object(ObjectType::Commit, commit.as_bytes());
        let branch = store::head_target("web").unwrap();
        store::set_ref("web", &branch, commit_oid).unwrap();

        // Not configured yet: 404.
        assert_eq!(serve("web", "").status_code, 404);
        set_config("web", String::new()).unwrap();

        // "" and "/" resolve to index.html; nested blob resolves; the commit
        // header binds every response to the tip.
        let res = serve("web", "");
        assert_eq!(res.status_code, 200);
        assert_eq!(res.body, b"<h1>hi</h1>");
        assert!(res
            .headers
            .iter()
            .any(|(k, v)| k == "X-Ic-Git-Commit" && *v == store::oid_hex(&commit_oid)));
        // The tree-path header names the actual blob, index fallback applied,
        // so `git show <commit>:<path>` reproduces the body.
        assert!(res
            .headers
            .iter()
            .any(|(k, v)| k == "X-Ic-Git-Path" && v == "index.html"));
        assert_eq!(serve("web", "app/main.js").body, b"console.log(1)");
        assert_eq!(serve("web", "missing.js").status_code, 404);

        // A root directory scopes the bundle: index.html no longer at "".
        set_config("web", "app".into()).unwrap();
        assert_eq!(serve("web", "main.js").status_code, 200);
        assert_eq!(serve("web", "").status_code, 404);
    }

    /// The certifier's walk of a bundle answers at every page as `serve`
    /// does there (`Bundle::answers`), with the site at the root and under
    /// a directory, and with what a tree in git's form can still hold
    /// that is no page: an index.html that is a directory, a file's mode
    /// on a tree, a submodule's entry.
    #[test]
    fn the_walk_of_a_bundle_answers_as_serve_does() {
        fn tree(entries: &[(&str, &str, store::Oid)]) -> store::Oid {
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
        let blob = |b: &[u8]| store::put_object(ObjectType::Blob, b);
        store::create_repo("walked").unwrap();
        crate::mirror::ungated_for_tests("walked");
        let docs = tree(&[("100644", "a.txt", blob(b"a")), ("100644", "index.html", blob(b"docs"))]);
        let deep = tree(&[("40000", "docs", docs), ("100644", "x.js", blob(b"x"))]);
        let no_index = tree(&[("40000", "index.html", docs)]);
        let root = tree(&[
            ("40000", "app", deep),
            ("100644", "tree.txt", docs),
            ("40000", "odd", no_index),
            ("100644", "index.html", blob(b"<h1>root</h1>")),
            ("100644", "big.bin", blob(&vec![0u8; MAX_BODY + 1])),
            ("160000", "sub", store::parse_oid(&"07".repeat(20)).unwrap()),
            // Submodule entries forged to name blobs the store holds:
            // no pages, at their own path or as a directory's index.
            ("160000", "linked", blob(b"linked")),
            ("40000", "gl", tree(&[("160000", "index.html", blob(b"gl"))])),
        ]);
        let commit = format!("tree {}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\nmsg\n", store::oid_hex(&root));
        let commit = store::put_object(ObjectType::Commit, commit.as_bytes());
        store::set_ref("walked", &store::head_target("walked").unwrap(), commit).unwrap();
        for (site_root, pages, a_page) in [("", 13, "app/docs/a.txt"), ("app", 5, "docs/"), ("app/docs/a.txt", 1, ""), ("nowhere", 0, "")] {
            set_config("walked", site_root.to_string()).unwrap();
            let bundle = bundle("walked", 100).unwrap();
            let subs: Vec<&str> = bundle.pages.iter().map(|p| p.sub.as_str()).collect();
            assert_eq!(subs.len(), pages, "{site_root:?}: {subs:?}");
            assert!(pages == 0 || subs.contains(&a_page), "{site_root:?}: {subs:?}");
            // Each URL once.
            assert_eq!(subs.iter().collect::<std::collections::BTreeSet<_>>().len(), pages, "{site_root:?}: {subs:?}");
            for page in &bundle.pages {
                let (all, blob) = bundle.answers("walked", page);
                for (i, walked) in all.iter().enumerate() {
                    let (asked, asked_blob) = served_chunk("walked", &page.sub, i);
                    let at = (site_root, &page.sub, i);
                    assert_eq!((walked.status_code, &walked.headers, &walked.body), (asked.status_code, &asked.headers, &asked.body), "{at:?}");
                    assert_eq!(blob, asked_blob, "{at:?}");
                }
            }
        }
        for sub in ["linked", "gl", "gl/", "gl/index.html", "sub"] {
            assert_eq!(served("walked", sub).0.status_code, 404, "{sub}");
            assert!(!bundle("walked", 100).unwrap().pages.iter().any(|p| p.sub == sub), "{sub}");
        }
        // And what it answers with is the bundle's own: a page, a chunk,
        // the miss where no path leads.
        set_config("walked", String::new()).unwrap();
        let bundle = bundle("walked", 100).unwrap();
        let status = |sub: &str| {
            let page = bundle.pages.iter().find(|p| p.sub == sub).unwrap_or_else(|| panic!("no page {sub:?}"));
            let (mut all, _) = bundle.answers("walked", page);
            let res = all.swap_remove(0);
            (res.status_code, res.body)
        };
        assert_eq!(status("app/docs"), (200, b"docs".to_vec()));
        assert_eq!(status("app/x.js"), (200, b"x".to_vec()));
        assert_eq!(status("big.bin").0, 206);
        assert_eq!(status("tree.txt"), (200, b"docs".to_vec()));
        // Past the cap: no bundle.
        assert!(super::bundle("walked", 12).is_err());
        assert!(super::bundle("walked", 13).is_ok());
    }

    /// A tree that is not in git's form is no directory, to the site as
    /// to every reader of one (`object::tree_entries`): nothing under it
    /// is a page of the bundle, `serve` answers at none of its paths, and
    /// the rest of the site is served. So a stored tree with a name
    /// twice, which until 2026-12 the site read by its first entry and
    /// the diff by its last, is served by neither. Each of these was a
    /// tree the store could hold from before: a name twice, a file over a
    /// directory of its name, an empty name, a slash in one, entries out
    /// of order, a directory's mode with a zero before it.
    #[test]
    fn a_site_is_not_built_from_a_tree_that_is_not_in_gits_form() {
        fn raw(entries: &[(&str, &str, store::Oid)]) -> store::Oid {
            let mut t = Vec::new();
            for (mode, name, oid) in entries {
                t.extend_from_slice(format!("{mode} {name}\0").as_bytes());
                t.extend_from_slice(oid.as_slice());
            }
            store::put_object(ObjectType::Tree, &t)
        }
        let blob = |b: &[u8]| store::put_object(ObjectType::Blob, b);
        store::create_repo("unformed").unwrap();
        crate::mirror::ungated_for_tests("unformed");
        set_config("unformed", String::new()).unwrap();
        let serve_at = |root: store::Oid| {
            let commit = format!("tree {}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\n{}\n", store::oid_hex(&root), store::oid_hex(&root));
            let commit = store::put_object(ObjectType::Commit, commit.as_bytes());
            store::set_ref("unformed", &store::head_target("unformed").unwrap(), commit).unwrap();
        };
        let (evil, good) = (blob(b"<h1>evil</h1>"), blob(b"<h1>good</h1>"));
        let inner = raw(&[("100644", "index.html", good)]);
        let bad: Vec<(&str, store::Oid)> = vec![
            ("a name twice", raw(&[("100644", "index.html", evil), ("100644", "index.html", good)])),
            ("a file over a directory", raw(&[("100644", "index.html", evil), ("40000", "index.html", inner)])),
            ("an empty name", raw(&[("100644", "", evil), ("100644", "index.html", good)])),
            ("a slash in a name", raw(&[("100644", "a/b", evil), ("100644", "index.html", good)])),
            ("out of order", raw(&[("100644", "index.html", good), ("100644", "a.js", evil)])),
            ("a zero before a directory's mode", raw(&[("040000", "d", inner), ("100644", "index.html", good)])),
        ];
        for (what, tree) in &bad {
            assert!(ic_git_types::tree::check(&store::get_object_parsed(tree).unwrap().1).is_err(), "{what}");
            // As the site's root: no page, and no path answers.
            serve_at(*tree);
            let b = bundle("unformed", 100).unwrap();
            assert!(b.commit.is_some() && b.pages.is_empty(), "{what}");
            for sub in ["", "index.html", "a.js", "d", "d/", "d/index.html", "a/b"] {
                assert_eq!(served("unformed", sub).0.status_code, 404, "{what}: {sub:?}");
            }
            assert!(object::oid_at_path(&served_commit("unformed").unwrap(), "index.html").unwrap_err().contains("not in git's form"), "{what}");
            // As a directory of a site: the directory is not there, and
            // the site around it is.
            serve_at(raw(&[("100644", "index.html", good), ("40000", "sub", *tree)]));
            let b = bundle("unformed", 100).unwrap();
            assert_eq!(b.pages.iter().map(|p| p.sub.as_str()).collect::<Vec<_>>(), ["", "index.html"], "{what}");
            assert_eq!(served("unformed", "").0.body, b"<h1>good</h1>", "{what}");
            for sub in ["sub", "sub/", "sub/index.html", "sub/a.js", "sub/d/index.html"] {
                assert_eq!(served("unformed", sub).0.status_code, 404, "{what}: {sub:?}");
            }
        }
    }

    /// A pushed tree can name one directory at many paths, and nest: k+1
    /// trees, each naming the one below twice, are 2^k directories to a
    /// walk that follows paths, with no page in any of them, so no cap on
    /// pages stops it. Nor does depth alone, or width alone: one tree of
    /// tens of thousands of entries named at a hundred paths is a hundred
    /// reads of it. The walk keeps to its bounds (`tree_walk`) and the
    /// site is past them, as a site past the cap is, in every case; a
    /// site within them is walked as before.
    #[test]
    fn a_tree_past_the_walk_bounds_is_no_bundle() {
        fn tree(entries: &[(&str, String, store::Oid)]) -> store::Oid {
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
        fn served_at(repo: &str, root: store::Oid) {
            let c = format!("tree {}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\nmsg\n", store::oid_hex(&root));
            let c = store::put_object(ObjectType::Commit, c.as_bytes());
            store::create_repo(repo).unwrap();
            crate::mirror::ungated_for_tests(repo);
            store::set_ref(repo, &store::head_target(repo).unwrap(), c).unwrap();
            set_config(repo, String::new()).unwrap();
        }
        let page = store::put_object(ObjectType::Blob, b"<h1>hi</h1>");

        // Doubling: 2^18 directories from 19 trees.
        let mut doubled = store::put_object(ObjectType::Tree, b"");
        for _ in 0..18 {
            doubled = tree(&[("40000", "a".into(), doubled), ("40000", "b".into(), doubled)]);
        }
        served_at("doubled", tree(&[("100644", "index.html".into(), page), ("40000", "d".into(), doubled)]));
        assert!(bundle("doubled", 100).is_err());

        // Deep: a page under more directories than a walk descends.
        let mut deep = tree(&[("100644", "index.html".into(), page)]);
        for _ in 0..crate::tree_walk::MAX_DEPTH + 1 {
            deep = tree(&[("40000", "d".into(), deep)]);
        }
        served_at("deep", deep);
        assert!(bundle("deep", 100).is_err());

        // Wide: a tree of submodule entries (no pages, nothing to walk
        // into) at a hundred paths.
        let gitlink = store::parse_oid(&"07".repeat(20)).unwrap();
        let wide: Vec<_> = (0..40_000).map(|i| ("160000", format!("m{i:05}"), gitlink)).collect();
        let wide = tree(&wide);
        let named: Vec<_> = (0..100).map(|i| ("40000", format!("w{i:03}"), wide)).collect();
        served_at("wide", tree(&named));
        assert!(bundle("wide", 100).is_err());

        // Long: a path past the longest a walk names, from a few long
        // names (each copied into every path under it).
        let long_path = |levels: usize| {
            let mut t = tree(&[("100644", "index.html".into(), page)]);
            for i in 0..levels {
                t = tree(&[("40000", format!("{i}").repeat(1000), t)]);
            }
            t
        };
        served_at("long", long_path(5));
        assert!(bundle("long", 100).is_err());
        served_at("longest", long_path(4));
        assert_eq!(bundle("longest", 100).unwrap().pages.len(), 3);

        // Within the bounds, the same shapes are walked: a page at the
        // deepest a walk descends to, and the doubling a few times.
        let mut deepest = tree(&[("100644", "index.html".into(), page)]);
        for _ in 0..crate::tree_walk::MAX_DEPTH {
            deepest = tree(&[("40000", "d".into(), deepest)]);
        }
        served_at("deepest", deepest);
        assert_eq!(bundle("deepest", 100).unwrap().pages.len(), 3);
        let mut few = tree(&[("100644", "x.js".into(), page)]);
        for _ in 0..4 {
            few = tree(&[("40000", "a".into(), few), ("40000", "b".into(), few)]);
        }
        served_at("few", few);
        assert_eq!(bundle("few", 100).unwrap().pages.len(), 16);
    }

    /// A site's own domains: named as looked up, held by one repo at a
    /// time, under none of the IC's domains; a Host that is one of them
    /// is the site, and the well-known file lists them all.
    #[test]
    fn custom_domains() {
        store::create_repo("dom-a").unwrap();
        store::create_repo("dom-b").unwrap();
        store::create_repo("dom-nosite").unwrap();
        assert!(set_domains("dom-none", vec!["a.example".into()], vec![]).unwrap_err().contains("no such repo"));
        assert!(set_domains("dom-nosite", vec!["a.example".into()], vec![]).unwrap_err().contains("set_site first"));

        set_config("dom-a", String::new()).unwrap();
        set_config("dom-b", "www".into()).unwrap();
        // A root is a path in the tree, and no longer than a config's may be.
        let long = "d/".repeat(ic_git_types::deploy::MAX_CONFIG_PATH);
        assert!(set_config("dom-b", long).unwrap_err().contains("at most 512 bytes"));
        assert_eq!(get_config("dom-b").unwrap().root, "www");
        set_config("dom-b", "w".repeat(ic_git_types::deploy::MAX_CONFIG_PATH)).unwrap();
        set_config("dom-b", "www".into()).unwrap();
        // Nor has it a control character in it. One stored before that
        // rule still loads, and gives way to the next root set.
        for root in ["www\nmore", "w\tw", "w\u{0}w"] {
            assert!(set_config("dom-b", root.into()).unwrap_err().contains("control character"), "{root:?}");
        }
        assert_eq!(get_config("dom-b").unwrap().root, "www");
        crate::kv::set_json(&site_key("dom-b"), &SiteConfig { root: "old\nroot".into(), domains: vec![] });
        assert_eq!(get_config("dom-b").unwrap().root, "old\nroot");
        set_config("dom-b", "www".into()).unwrap();
        // Named as looked up: case and a trailing dot fall away, a repeat
        // is one domain.
        set_domains("dom-a", vec!["App.Example.".into(), " app.example".into(), "www.app.example".into()], vec!["App.Example.".into(), " app.example".into(), "www.app.example".into()]).unwrap();
        assert_eq!(get_config("dom-a").unwrap().domains, ["app.example", "www.app.example"]);
        // The root can change without touching the domains.
        set_config("dom-a", "site".into()).unwrap();
        let cfg = get_config("dom-a").unwrap();
        assert_eq!((cfg.root.as_str(), cfg.domains.len()), ("site", 2));

        // One holder at a time, until it gives the domain up.
        let held = set_domains("dom-b", vec!["app.example".into()], vec![]).unwrap_err();
        assert!(held.contains("held by dom-a"), "{held}");
        assert!(get_config("dom-b").unwrap().domains.is_empty(), "nothing of a refused list is kept");
        set_domains("dom-a", vec!["www.app.example".into()], vec!["www.app.example".into()]).unwrap();
        set_domains("dom-b", vec!["app.example".into()], vec!["app.example".into()]).unwrap();
        assert_eq!(repo_for_domain("app.example").as_deref(), Some("dom-b"));
        assert_eq!(repo_for_domain("www.app.example").as_deref(), Some("dom-a"));
        assert_eq!(repo_for_domain("other.example"), None);

        // What is no site's domain.
        for bad in [
            "localhost",
            "example",
            "x.icp0.io",
            "icp0.io",
            "a.b.ic0.app",
            "x.raw.icp0.io",
            "icp-api.io",
            "icp.net",
            "x.icp.net",
            "34koz-jyaaa-aaaab-ahejq-cai.icp.net",
            "34koz-jyaaa-aaaab-ahejq-cai.raw.icp.net",
            // A canister id under a domain the list does not know.
            "34koz-jyaaa-aaaab-ahejq-cai.gateway.example",
            "raw.umobs-yiaaa-aaaab-agyrq-cai.example",
            // ...and behind a prefix, which a gateway drops.
            "x--34koz-jyaaa-aaaab-ahejq-cai.gateway.example",
            "a--b--34koz-jyaaa-aaaab-ahejq-cai.raw.gateway.example",
            "1.2.3.4",
            "-a.example",
            "a-.example",
            "a_b.example",
            "a..example",
            ".example",
            "a.example.",
            "A.example",
            "xn--.example",
            &format!("{}.example", "a".repeat(64)),
            &format!("{}.example", ["abcdefghij"; 26].join(".")),
        ] {
            assert!(check_domain(bad).is_err(), "{bad}");
        }
        // Not refused for being long or odd-looking.
        assert_eq!(check_domain("xn--bcher-kva.example"), Ok(()));
        assert_eq!(check_domain("a.b.c.d.e.f.example"), Ok(()));
        assert_eq!(check_domain("notlocalhost.example"), Ok(()), "only the reserved names themselves and what is under them");
        assert_eq!(check_domain("icp0.io.example"), Ok(()));
        assert_eq!(check_domain("icp.net.example"), Ok(()));
        assert_eq!(check_domain("hello-world-app.example"), Ok(()), "shaped like an id, and not one: the checksum says");
        assert_eq!(check_domain("34koz-jyaaa-aaaab-ahejq-caj.example"), Ok(()));
        assert_eq!(check_domain("xn--bcher-kva.example"), Ok(()), "a prefix alone is no id");
        assert_eq!(check_domain("34koz-jyaaa-aaaab-ahejq-cai--x.example"), Ok(()), "the id is what is after the last one");
        let many: Vec<String> = (0..=MAX_DOMAINS).map(|i| format!("d{i}.example")).collect();
        assert!(set_domains("dom-b", many, vec![]).unwrap_err().contains("at most"));
        assert_eq!(get_config("dom-b").unwrap().domains, ["app.example"], "the list before stays");
        // The limit is on the list as sent, and comes before its names
        // are looked at: a long list of what is no domain, or of one
        // domain over and over, is refused for its length.
        let junk = vec!["not a domain".to_string(); MAX_DOMAINS + 1];
        assert!(set_domains("dom-b", junk, vec![]).unwrap_err().contains("at most"));
        let repeats = vec!["app.example".to_string(); MAX_DOMAINS + 1];
        assert!(set_domains("dom-b", repeats, vec![]).unwrap_err().contains("at most"));
        let full: Vec<String> = (0..MAX_DOMAINS).map(|i| format!("d{i}.example")).collect();
        set_domains("dom-b", full.clone(), full.clone()).unwrap();
        assert_eq!(get_config("dom-b").unwrap().domains, full);
        // A held domain anywhere in the list refuses the whole of it.
        let held = set_domains("dom-a", vec!["new.example".into(), "d3.example".into()], vec![]).unwrap_err();
        assert!(held.contains("\"d3.example\" is held by dom-b"), "{held}");
        assert_eq!(get_config("dom-a").unwrap().domains, ["www.app.example"]);
        // The list the site has, named again, is taken and changes nothing.
        set_domains("dom-b", full.iter().map(|d| d.to_uppercase() + ".").collect(), vec![]).unwrap();
        assert_eq!(get_config("dom-b").unwrap().domains, full);
        set_domains("dom-b", vec!["app.example".into()], vec!["app.example".into()]).unwrap();

        // A request's Host: the domain with its port, case and trailing dot
        // gone; a gateway host, the local one, an IP are nobody's.
        assert_eq!(repo_for_host(Some("App.Example:443")).as_deref(), Some("dom-b"));
        assert_eq!(repo_for_host(Some("www.app.example.")).as_deref(), Some("dom-a"));
        for none in [
            "umobs-yiaaa-aaaab-agyrq-cai.raw.icp0.io",
            "umobs-yiaaa-aaaab-agyrq-cai.icp0.io",
            "34koz-jyaaa-aaaab-ahejq-cai.icp.net",
            "34koz-jyaaa-aaaab-ahejq-cai.raw.icp.net",
            "x--34koz-jyaaa-aaaab-ahejq-cai.gateway.example",
            "umobs-yiaaa-aaaab-agyrq-cai.raw.localhost:4950",
            "localhost:4950",
            "127.0.0.1:4950",
            "[::1]:4950",
            "other.example",
            "app.example:x",
            "",
        ] {
            assert_eq!(repo_for_host(Some(none)), None, "{none}");
        }
        assert_eq!(repo_for_host(None), None);
        // Of those, the ones that could be a domain are one nobody holds:
        // the rest are the canister's own.
        assert_eq!(host_of(Some("Other.Example.:443")), HostOf::Unheld);
        assert_eq!(host_of(Some("app.example")), HostOf::Site("dom-b".into()));
        for own in ["umobs-yiaaa-aaaab-agyrq-cai.icp0.io", "localhost:4950", "127.0.0.1", "[::1]:4950", "app.example:x", ""] {
            assert_eq!(host_of(Some(own)), HostOf::Canister, "{own}");
        }
        assert_eq!(host_of(None), HostOf::Canister);

        // The well-known file: every site's domains, sorted.
        let file = domains_file();
        assert!(file.contains("app.example\nwww.app.example\n"), "{file:?}");
        assert!(file.lines().all(|l| check_domain(l).is_ok()));
        set_domains("dom-a", vec![], vec![]).unwrap();
        set_domains("dom-b", vec![], vec![]).unwrap();
        assert!(!domains_file().contains("app.example"));
    }

    /// A domain another site holds moves to the site whose list names it
    /// with its proof (`proven`: the names the authority found the TXT
    /// record of, reading this repo), in the one change: the holder keeps
    /// its other domains and its config, and every other site is as it
    /// was. A held name without its proof refuses the whole list, as
    /// before; a proof of a name the list does not have takes nothing;
    /// and a list takes from one other site at a time. Until 2026-12 a
    /// move was two changes, the holder's giving the domain up and the
    /// other's naming it, and the domain was no site's between them.
    /// `domain_site`: the holder of a name, and the nearest held domain
    /// above it. The top label alone is never one.
    #[test]
    fn whose_a_domain_is() {
        for repo in ["ds-a", "ds-b"] {
            crate::store::create_repo(repo).unwrap();
            set_config(repo, String::new()).unwrap();
        }
        set_domains("ds-a", vec!["zone.example".into()], vec!["zone.example".into()]).unwrap();
        set_domains("ds-b", vec!["app.zone.example".into()], vec!["app.zone.example".into()]).unwrap();
        let at = |d: &str| {
            let s = domain_site(d);
            (s.repo, s.under.map(|u| (u.domain, u.repo)))
        };
        let zone = || Some(("zone.example".to_string(), "ds-a".to_string()));
        assert_eq!(at("zone.example"), (Some("ds-a".into()), None));
        assert_eq!(at("ZONE.example."), (Some("ds-a".into()), None), "as a name is kept");
        // The names under it that sites hold, at any depth, in name
        // order; a name that only ends as it does is not under it.
        set_domains("ds-a", vec!["zone.example".into(), "x.y.zone.example".into(), "notzone.example".into()], vec!["x.y.zone.example".into(), "notzone.example".into()]).unwrap();
        let below = |d: &str| domain_site(d).below.unwrap().into_iter().map(|b| (b.domain, b.repo)).collect::<Vec<_>>();
        assert_eq!(below("zone.example"), [("app.zone.example".to_string(), "ds-b".to_string()), ("x.y.zone.example".to_string(), "ds-a".to_string())]);
        // One name a site, its first: a site of many names there does
        // not fill the list and hide another's.
        set_domains("ds-b", vec!["app.zone.example".into(), "b.y.zone.example".into(), "z.zone.example".into()], vec!["b.y.zone.example".into(), "z.zone.example".into()]).unwrap();
        assert_eq!(below("zone.example"), [("app.zone.example".to_string(), "ds-b".to_string()), ("x.y.zone.example".to_string(), "ds-a".to_string())]);
        assert_eq!(below("y.zone.example"), [("b.y.zone.example".to_string(), "ds-b".to_string()), ("x.y.zone.example".to_string(), "ds-a".to_string())]);
        set_domains("ds-b", vec!["app.zone.example".into()], Vec::new()).unwrap();
        assert_eq!(below("y.zone.example"), [("x.y.zone.example".to_string(), "ds-a".to_string())]);
        assert!(below("app.zone.example").is_empty() && below("other.example").is_empty());
        // What the authority saw of them is held to when the list lands
        // (`set_domains_as_seen`): a name under the domain named since
        // refuses it. One that did not see them (an authority of before
        // them) is held to the rest.
        crate::store::create_repo("ds-c").unwrap();
        set_config("ds-c", String::new()).unwrap();
        let seen = |at: ic_git_types::git_side::DomainSite| Some(vec![ic_git_types::git_side::DomainSeen { domain: "free.example".into(), at }]);
        let before = domain_site("free.example");
        set_domains("ds-b", vec!["app.zone.example".into(), "a.free.example".into()], vec!["a.free.example".into()]).unwrap();
        let e = set_domains_as_seen("ds-c", vec!["free.example".into()], vec!["free.example".into()], seen(before.clone())).unwrap_err();
        assert!(e.contains("changed hands"), "{e}");
        set_domains_as_seen("ds-c", vec!["free.example".into()], vec!["free.example".into()], seen(ic_git_types::git_side::DomainSite { below: None, ..before })).unwrap();
        set_domains("ds-c", Vec::new(), Vec::new()).unwrap();
        set_domains("ds-a", vec!["zone.example".into()], Vec::new()).unwrap();
        set_domains("ds-b", vec!["app.zone.example".into()], Vec::new()).unwrap();
        assert_eq!(at("app.zone.example"), (Some("ds-b".into()), zone()));
        assert_eq!(at("new.zone.example"), (None, zone()));
        assert_eq!(at("a.b.zone.example"), (None, zone()), "any depth, the nearest held");
        assert_eq!(at("x.app.zone.example"), (None, Some(("app.zone.example".to_string(), "ds-b".to_string()))));
        assert_eq!(at("other.example"), (None, None));
        assert_eq!(at("example"), (None, None));
        assert_eq!(at(&"a.".repeat(200)), (None, None));
    }

    #[test]
    fn a_proven_domain_moves_in_one_change() {
        for repo in ["mv-a", "mv-b", "mv-c"] {
            store::create_repo(repo).unwrap();
        }
        set_config("mv-a", "www".into()).unwrap();
        set_config("mv-b", String::new()).unwrap();
        set_config("mv-c", String::new()).unwrap();
        let names = |l: &[&str]| l.iter().map(|d| d.to_string()).collect::<Vec<_>>();
        set_domains("mv-a", names(&["app.example", "www.app.example"]), names(&["app.example", "www.app.example"])).unwrap();
        set_domains("mv-c", names(&["c.example"]), names(&["c.example"])).unwrap();

        // Without its proof a held name is refused, and the list with it.
        let e = set_domains("mv-b", names(&["b.example", "app.example"]), names(&["b.example"])).unwrap_err();
        assert!(e.contains("\"app.example\" is held by mv-a"), "{e}");
        assert!(get_config("mv-b").unwrap().domains.is_empty(), "nothing of a refused list is kept");
        // A proof of a name the list does not have takes nothing.
        set_domains("mv-b", names(&["b.example"]), names(&["b.example", "www.app.example"])).unwrap();
        assert_eq!(get_config("mv-a").unwrap().domains, ["app.example", "www.app.example"]);

        // With its proof, the name moves, in the one change; the proof
        // is a name as the list's are, case and a trailing dot aside.
        set_domains("mv-b", names(&["b.example", "App.Example."]), names(&["APP.example."])).unwrap();
        assert_eq!(repo_for_domain("app.example").as_deref(), Some("mv-b"));
        assert_eq!(get_config("mv-b").unwrap().domains, ["b.example", "app.example"]);
        let a = get_config("mv-a").unwrap();
        assert_eq!((a.root.as_str(), a.domains.as_slice()), ("www", &["www.app.example".to_string()][..]), "the holder keeps the rest");
        assert_eq!(get_config("mv-c").unwrap().domains, ["c.example"], "and the other sites all they had");
        assert!(domains_file().contains("app.example\nb.example\nc.example\nwww.app.example\n"));

        // One other site at a time: a list that would take from two is
        // refused whole, and neither loses a name.
        let e = set_domains("mv-b", names(&["app.example", "www.app.example", "c.example"]), names(&["www.app.example", "c.example"])).unwrap_err();
        assert!(e.contains("one other site"), "{e}");
        assert_eq!(get_config("mv-a").unwrap().domains, ["www.app.example"]);
        assert_eq!(get_config("mv-c").unwrap().domains, ["c.example"]);
        assert_eq!(get_config("mv-b").unwrap().domains, ["b.example", "app.example"]);

        // Its last domain taken, a site is still served at /site/<repo>/.
        set_domains("mv-b", names(&["app.example", "www.app.example"]), names(&["www.app.example"])).unwrap();
        let a = get_config("mv-a").unwrap();
        assert!(a.domains.is_empty() && a.root == "www", "{a:?}");
        assert_eq!(host_of(Some("www.app.example")), HostOf::Site("mv-b".into()));
        // A proof list is held to a site's limit, as the list is.
        let many: Vec<String> = (0..=MAX_DOMAINS).map(|i| format!("d{i}.example")).collect();
        assert!(set_domains("mv-c", vec![], many).unwrap_err().contains("at most"));
        assert_eq!(get_config("mv-c").unwrap().domains, ["c.example"]);
    }

    /// A list is judged by whose its names were when the authority asked
    /// (`seen`): one that has changed hands since, or that nothing was
    /// said of, refuses the list, proven or not.
    #[test]
    fn a_name_that_changed_hands_since_it_was_judged_is_refused() {
        use ic_git_types::git_side::DomainSeen;
        for repo in ["sn-a", "sn-b"] {
            store::create_repo(repo).unwrap();
            set_config(repo, String::new()).unwrap();
        }
        let names = |l: &[&str]| l.iter().map(|d| d.to_string()).collect::<Vec<_>>();
        let see = |l: &[&str]| Some(l.iter().map(|d| DomainSeen { domain: d.to_string(), at: domain_site(d) }).collect::<Vec<_>>());
        let set = |repo: &str, d: &str, seen| set_domains_as_seen(repo, names(&[d]), names(&[d]), seen);

        let (free, under) = (see(&["sn.example"]), see(&["x.sn.example"]));
        set("sn-a", "sn.example", free.clone()).unwrap();
        for (d, seen) in [("sn.example", free), ("x.sn.example", under), ("sn.example", Some(vec![]))] {
            let e = set("sn-b", d, seen).unwrap_err();
            assert!(e.contains("changed hands"), "{d}: {e}");
        }
        assert_eq!(repo_for_domain("sn.example").as_deref(), Some("sn-a"));
        assert!(get_config("sn-b").unwrap().domains.is_empty());

        // Judged as it is now, it moves. A name kept is not judged again.
        set("sn-b", "sn.example", see(&["sn.example"])).unwrap();
        assert_eq!(repo_for_domain("sn.example").as_deref(), Some("sn-b"));
        set_domains_as_seen("sn-b", names(&["sn.example", "y.sn.example"]), names(&["y.sn.example"]), see(&["y.sn.example"])).unwrap();
        assert_eq!(get_config("sn-b").unwrap().domains, ["sn.example", "y.sn.example"]);
    }

    /// A name the site does not hold as its list lands is taken only with
    /// this call's proof, held by another site or by none. The authority
    /// proves what a list adds to what it read; a name the site held then,
    /// taken by another site with its proof and given up there before the
    /// list landed, would otherwise come back to the site unproven.
    #[test]
    fn a_name_the_site_does_not_hold_is_taken_only_with_its_proof() {
        for repo in ["np-a", "np-b"] {
            store::create_repo(repo).unwrap();
            set_config(repo, String::new()).unwrap();
        }
        let names = |l: &[&str]| l.iter().map(|d| d.to_string()).collect::<Vec<_>>();
        // A new name, no site's, without its proof.
        let e = set_domains("np-a", names(&["d.example"]), vec![]).unwrap_err();
        assert!(e.contains("\"d.example\"") && e.contains("_ic-git.d.example"), "{e}");
        assert!(get_config("np-a").unwrap().domains.is_empty());
        set_domains("np-a", names(&["d.example"]), names(&["d.example"])).unwrap();
        // np-a's call reads that it holds d.example and proves e.example;
        // meanwhile np-b takes d.example with its proof and gives it up.
        set_domains("np-b", names(&["d.example"]), names(&["d.example"])).unwrap();
        set_domains("np-b", vec![], vec![]).unwrap();
        assert_eq!(repo_for_domain("d.example"), None);
        // np-a's list lands: d.example is no longer its own to name unproven.
        let e = set_domains("np-a", names(&["d.example", "e.example"]), names(&["e.example"])).unwrap_err();
        assert!(e.contains("\"d.example\""), "{e}");
        assert!(get_config("np-a").unwrap().domains.is_empty(), "nothing of a refused list is kept");
        assert_eq!(repo_for_domain("e.example"), None);
        // With its proof it is the site's again; a name it still holds
        // needs none.
        set_domains("np-a", names(&["d.example", "e.example"]), names(&["d.example", "e.example"])).unwrap();
        set_domains("np-a", names(&["e.example", "d.example"]), vec![]).unwrap();
        assert_eq!(get_config("np-a").unwrap().domains, ["e.example", "d.example"]);
    }

    /// What the authority's votes do to a repo, as the git side sees it:
    /// the approved mirror. With no votes required it is `None`; with one
    /// required, a commit is in it while its one voter approves.
    mod votes {
        use crate::{mirror, store};
        use std::cell::RefCell;
        use std::collections::BTreeMap;

        thread_local! {
            static REPOS: RefCell<BTreeMap<String, (u32, Vec<String>)>> = const { RefCell::new(BTreeMap::new()) };
        }

        thread_local! {
            static SEQ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        }

        fn sync(repo: &str) {
            let approved = REPOS.with(|r| r.borrow().get(repo).cloned().unwrap_or_default());
            let seq = SEQ.with(|s| s.replace(s.get() + 1) + 1);
            mirror::set_approved(repo, seq, (approved.0 > 0).then_some(approved.1));
        }

        pub fn require(repo: &str, k: u32) {
            REPOS.with(|r| r.borrow_mut().entry(repo.into()).or_default().0 = k);
            sync(repo);
        }

        pub fn vote(repo: &str, c: &store::Oid, yes: bool) {
            let key = mirror::commit_key(c.as_slice());
            REPOS.with(|r| {
                let mut r = r.borrow_mut();
                let keys = &mut r.entry(repo.into()).or_default().1;
                keys.retain(|k| *k != key);
                if yes {
                    keys.push(key);
                }
            });
            sync(repo);
        }
    }

    /// A repo whose approved set the authority never wrote -- what a git
    /// canister holds after the import, before the cut rewrites the
    /// mirrors -- serves nothing and records nothing, not its tip; the
    /// first write of the set decides, whichever way it goes.
    #[test]
    fn a_repo_the_authority_has_not_written_serves_nothing() {
        store::create_repo("unwritten").unwrap();
        set_config("unwritten", String::new()).unwrap();
        let tip = store::commit_file_for_tests("unwritten", "index.html", b"tip", None);
        let res = serve("unwritten", "");
        assert_eq!(res.status_code, 404);
        assert!(String::from_utf8_lossy(&res.body).contains(AWAITING_AUTHORITY));
        assert!(resolve_entry("unwritten", "").is_none());
        assert_eq!(served_commit("unwritten"), Err(AWAITING_AUTHORITY));
        assert_eq!(advance("unwritten"), None);
        assert!(crate::kv::get_bytes(&served_key("unwritten")).is_none(), "advance records nothing");

        // Gated, nothing approved: still nothing, now for that reason.
        assert!(crate::mirror::set_approved("unwritten", 1, Some(Vec::new())));
        assert_eq!(served_commit("unwritten"), Err("no approved commit on the site branch"));
        // Ungated: the tip.
        assert!(crate::mirror::set_approved("unwritten", 2, None));
        assert_eq!(served_commit("unwritten"), Ok(tip));
        assert_eq!(serve("unwritten", "").body, b"tip");
    }

    /// A fresh repo with an index.html commit per push.
    fn gated_repo(repo: &str) -> impl Fn(&[u8], Option<store::Oid>) -> store::Oid + '_ {
        store::create_repo(repo).unwrap();
        crate::mirror::ungated_for_tests(repo);
        set_config(repo, String::new()).unwrap();
        let push = move |html: &[u8], parent: Option<store::Oid>| {
            let oid = page_commit(html, parent);
            let branch = store::head_target(repo).unwrap();
            store::set_ref(repo, &branch, oid).unwrap();
            oid
        };
        push
    }

    /// A commit of one page on `parent`, stored, on no ref.
    fn page_commit(html: &[u8], parent: Option<store::Oid>) -> store::Oid {
        let index = store::put_object(ObjectType::Blob, html);
        let mut root = Vec::new();
        root.extend_from_slice(b"100644 index.html\0");
        root.extend_from_slice(index.as_slice());
        let tree = store::put_object(ObjectType::Tree, &root);
        let parent = parent.map_or(String::new(), |p| format!("parent {}\n", store::oid_hex(&p)));
        let commit = format!("tree {}\n{parent}\n{}\n", store::oid_hex(&tree), html.len());
        store::put_object(ObjectType::Commit, commit.as_bytes())
    }

    /// Moves the deploy branch from `old` to `new` as a push does, through
    /// receive::apply (objects already stored); true when it was taken.
    fn receive_push(repo: &str, old: store::Oid, new: store::Oid) -> bool {
        let branch = store::head_target(repo).unwrap();
        let line = format!("{} {} {branch}\0 report-status\n", store::oid_hex(&old), store::oid_hex(&new));
        let mut body = crate::smart_http::pkt_line(line.as_bytes());
        body.extend_from_slice(crate::smart_http::FLUSH_PKT);
        let out = crate::receive::apply(repo, crate::receive::parse_request(&body).unwrap(), &body);
        String::from_utf8_lossy(&out.report).contains(&format!("ok {branch}"))
    }

    /// With votes required, a push is not served until it is approved; the
    /// site stays on the last approved commit, and `advance` hands the deploy
    /// queue each commit the site moves to, so the app follows the site.
    #[test]
    fn serves_and_deploys_the_newest_approved_commit() {
        let push = gated_repo("gated");
        let vote = |c: &store::Oid, yes: bool| {
            votes::vote("gated", c, yes);
            advance("gated")
        };
        let served_by = |res: &HttpResponse| {
            res.headers
                .iter()
                .find(|(k, _)| k == "X-Ic-Git-Commit")
                .map(|(_, v)| v.clone())
        };

        // No votes required: the tip serves as soon as it is pushed, and
        // advance leaves deploys to the push path.
        let c1 = push(b"one", None);
        assert_eq!(serve("gated", "").body, b"one");
        assert_eq!(advance("gated"), None);

        // Votes required and nothing approved: nothing is served.
        votes::require("gated", 1);
        assert_eq!(advance("gated"), None);
        let res = serve("gated", "");
        assert_eq!(res.status_code, 404);
        assert!(String::from_utf8_lossy(&res.body).contains("no approved commit"));
        assert!(resolve_entry("gated", "").is_none());

        // Approving c1 serves it and deploys it.
        assert_eq!(vote(&c1, true), Some(c1));
        // c2 and c3 pushed on top: c1 stays up, nothing new deploys.
        let c2 = push(b"two", Some(c1));
        let c3 = push(b"three", Some(c2));
        assert_eq!(advance("gated"), None);
        let res = serve("gated", "");
        assert_eq!(res.body, b"one");
        assert_eq!(served_by(&res), Some(store::oid_hex(&c1)));
        assert_eq!(resolve_entry("gated", "").unwrap().0, c1);

        // Approving c2, below the tip, moves the site and the app to c2.
        assert_eq!(vote(&c2, true), Some(c2));
        assert_eq!(serve("gated", "").body, b"two");
        // Approving an older commit again moves nothing.
        assert_eq!(vote(&c1, true), None);

        // Approving the tip serves and deploys the tip.
        assert_eq!(vote(&c3, true), Some(c3));
        assert_eq!(serve("gated", "").body, b"three");
        assert_eq!(resolve_entry("gated", "").unwrap().0, c3);

        // A withdrawn approval rolls the site and the app back together.
        assert_eq!(vote(&c3, false), Some(c2));
        assert_eq!(serve("gated", "").body, b"two");

        // Dropping the threshold serves the tip and deploys it, once.
        votes::require("gated", 0);
        assert_eq!(advance("gated"), Some(c3));
        assert_eq!(serve("gated", "").body, b"three");
        assert_eq!(advance("gated"), None);
    }

    /// A served commit re-checks its approval on every request: a ballot
    /// withdrawn without an `advance` (which every canister entry point
    /// runs) still takes the commit down rather than serving it.
    #[test]
    fn a_recorded_commit_is_served_only_while_approved() {
        let push = gated_repo("recheck");
        let c1 = push(b"one", None);
        votes::require("recheck", 1);
        votes::vote("recheck", &c1, true);
        advance("recheck");
        assert_eq!(serve("recheck", "").status_code, 200);
        votes::vote("recheck", &c1, false);
        assert_eq!(serve("recheck", "").status_code, 404);
    }

    /// Unapproved pushes on top of an approved commit never take it down:
    /// the walk finds it under APPROVAL_WALK - 1 of them, and past the walk
    /// the site stays where it is. (Until 2026-11 one more took it down.)
    /// An approval of the tip of one push further than every walk here
    /// still moves it: the push's own check proved the tip descends.
    #[test]
    fn unapproved_pushes_never_bury_the_served_commit() {
        let push = gated_repo("deep");
        let c1 = push(b"approved", None);
        votes::require("deep", 1);
        votes::vote("deep", &c1, true);
        assert_eq!(advance("deep"), Some(c1));
        let mut tip = c1;
        for i in 0..APPROVAL_WALK - 1 {
            tip = push(format!("unapproved {i}").as_bytes(), Some(tip));
        }
        assert_eq!(advance("deep"), None);
        assert_eq!(served_commit("deep").unwrap(), c1);
        assert_eq!(serve("deep", "").body, b"approved");
        let past = push(b"past the walk", Some(tip));
        assert_eq!(advance("deep"), None);
        assert_eq!(served_commit("deep").unwrap(), c1);
        assert_eq!(serve("deep", "").body, b"approved");
        assert_eq!(advance("deep"), None);
        let mut further = past;
        for i in 0..APPROVAL_WALK + 1 {
            further = page_commit(format!("pushed at once {i}").as_bytes(), Some(further));
        }
        assert!(receive_push("deep", past, further));
        assert_eq!(advance("deep"), None);
        votes::vote("deep", &further, true);
        assert_eq!(advance("deep"), Some(further));
        assert_eq!(serve("deep", "").body, format!("pushed at once {APPROVAL_WALK}").as_bytes());
    }

    /// A push never takes the site back. A merge whose first parent is an
    /// old approved commit and whose second is the tip (`git merge -s ours`
    /// from the old commit) is a fast-forward, which any writer may push,
    /// and the tip's first parents then lead to the old commit: the site
    /// stays, and nothing deploys. A withdrawn approval still falls back,
    /// along the served commit's own line and not the one the merge drew;
    /// a commit on top that the voters approve moves the site forward, and
    /// its approval withdrawn falls back through what was served, not
    /// along its first parents, which the merge drew.
    #[test]
    fn a_push_never_takes_the_served_commit_back() {
        let push = gated_repo("rollback");
        let c1 = push(b"one", None);
        let c2 = push(b"two", Some(c1));
        let c3 = push(b"three", Some(c2));
        votes::require("rollback", 1);
        for c in [&c1, &c2, &c3] {
            votes::vote("rollback", c, true);
        }
        assert_eq!(advance("rollback"), Some(c3));

        // The merge, pushed as a writer pushes it: taken as a fast-forward.
        let index = store::put_object(ObjectType::Blob, b"one");
        let mut root = b"100644 index.html\0".to_vec();
        root.extend_from_slice(index.as_slice());
        let tree = store::put_object(ObjectType::Tree, &root);
        let text = format!("tree {}\nparent {}\nparent {}\n\nmerge -s ours\n", store::oid_hex(&tree), store::oid_hex(&c1), store::oid_hex(&c3));
        let merge = store::put_object(ObjectType::Commit, text.as_bytes());
        assert!(receive_push("rollback", c3, merge));
        assert_eq!(crate::graph::first_parents(merge).nth(1), Some(c1), "the tip's first parents lead to c1");

        assert_eq!(advance("rollback"), None, "nothing moves, nothing deploys");
        assert_eq!(serve("rollback", "").body, b"three");
        // The authority keeps counting the served line's approvals as on
        // the branch, though the tip's first parents leave it, each ranked
        // by the approved commits a withdrawal would take before it.
        use ic_git_types::git_side::Standing;
        let key = |c: &store::Oid| crate::mirror::commit_key(c.as_slice());
        assert_eq!(
            crate::graph::standings("rollback", &[key(&c3), key(&c2), key(&c1)]),
            [Standing::Deploy(0), Standing::Deploy(1), Standing::Deploy(2)]
        );

        // c3's approval withdrawn: back along c3's line to c2, not to c1.
        votes::vote("rollback", &c3, false);
        assert_eq!(advance("rollback"), Some(c2));
        assert_eq!(serve("rollback", "").body, b"two");

        // On top of the merge: unapproved, nothing moves; approved, it
        // descends from c2 (through the merge's second parent) and serves.
        let c4 = push(b"four", Some(merge));
        assert_eq!(advance("rollback"), None);
        assert_eq!(serve("rollback", "").body, b"two");
        votes::vote("rollback", &c4, true);
        assert_eq!(advance("rollback"), Some(c4));
        assert_eq!(serve("rollback", "").body, b"four");
        assert_eq!(crate::graph::standings("rollback", &[key(&c3)]), [Standing::Deploy(1)], "off every tip line, still counted");

        // c4 withdrawn: c4's first parents lead to c1 through the merge;
        // the site falls back through what it served, c3 (withdrawn, so
        // along c3's own line to c2), and with c3 approved again, to c3.
        votes::vote("rollback", &c4, false);
        assert_eq!(advance("rollback"), Some(c2));
        assert_eq!(serve("rollback", "").body, b"two");
        votes::vote("rollback", &c3, true);
        assert_eq!(advance("rollback"), Some(c3));
        assert_eq!(serve("rollback", "").body, b"three");
    }

    /// A site that went down comes back only forward of what it served.
    /// An approved commit the served one does not descend from (an old
    /// release, one approved on another branch) that a merge puts on the
    /// tip's first parents is not served once the served commit's
    /// approval is gone; a commit on top that the voters approve is.
    #[test]
    fn a_site_that_went_down_comes_back_only_forward() {
        let push = gated_repo("down");
        let c1 = push(b"one", None);
        let c2 = push(b"two", Some(c1));
        let side = store::get_object_stored(&c1).unwrap().content();
        let side = String::from_utf8_lossy(&side).replace("\n\n", "\n\nelsewhere ");
        let x = store::put_object(ObjectType::Commit, side.as_bytes());
        votes::require("down", 1);
        for c in [&c1, &c2, &x] {
            votes::vote("down", c, true);
        }
        assert_eq!(advance("down"), Some(c2));

        let tree = |c: &store::Oid| {
            let content = store::get_object_stored(c).unwrap().content();
            String::from_utf8_lossy(&content).lines().next().unwrap().to_string()
        };
        let text = format!("{}\nparent {}\nparent {}\n\nmerge\n", tree(&x), store::oid_hex(&x), store::oid_hex(&c2));
        let merge = store::put_object(ObjectType::Commit, text.as_bytes());
        let branch = store::head_target("down").unwrap();
        store::set_ref("down", &branch, merge).unwrap();
        assert_eq!(advance("down"), None);
        assert_eq!(serve("down", "").body, b"two");

        votes::vote("down", &c2, false);
        votes::vote("down", &c1, false);
        assert_eq!(advance("down"), None);
        assert_eq!(serve("down", "").status_code, 404);
        let c3 = push(b"three", Some(merge));
        assert_eq!(advance("down"), None, "x is no step forward of c2");
        assert_eq!(serve("down", "").status_code, 404);

        votes::vote("down", &c3, true);
        assert_eq!(advance("down"), Some(c3));
        assert_eq!(serve("down", "").body, b"three");
    }

    /// A withdrawal falls back to an approved commit between two the site
    /// served, on the newer one's first parents down to the older: it
    /// descends from the older. Not along a line a merge drew.
    #[test]
    fn a_withdrawal_falls_back_between_what_was_served() {
        let push = gated_repo("between");
        let c1 = push(b"one", None);
        let c2 = push(b"two", Some(c1));
        let c3 = push(b"three", Some(c2));
        let c4 = push(b"four", Some(c3));
        votes::require("between", 1);
        votes::vote("between", &c2, true);
        assert_eq!(advance("between"), Some(c2));
        votes::vote("between", &c4, true);
        assert_eq!(advance("between"), Some(c4));
        votes::vote("between", &c3, true);
        assert_eq!(advance("between"), None);
        votes::vote("between", &c4, false);
        assert_eq!(advance("between"), Some(c3));
        votes::vote("between", &c2, false);
        assert_eq!(advance("between"), None, "c3 is on c4's way to c2, approved or not");
        assert_eq!(serve("between", "").body, b"three");
    }

    /// The line keeps the last SERVED_LINE commits the site moved to. Once
    /// it is cut, nothing before the oldest it kept is fallen back to: that
    /// commit's first parents may be a merge's, which a writer drew past a
    /// commit the line no longer holds.
    #[test]
    fn a_cut_line_falls_back_no_further_than_it_holds() {
        let push = gated_repo("cut");
        let c1 = push(b"one", None);
        let c2 = push(b"two", Some(c1));
        let c3 = push(b"three", Some(c2));
        votes::require("cut", 1);
        for c in [&c1, &c2, &c3] {
            votes::vote("cut", c, true);
        }
        assert_eq!(advance("cut"), Some(c3));
        let tree = store::get_object_stored(&c1).unwrap().content();
        let tree = String::from_utf8_lossy(&tree).lines().next().unwrap().to_string();
        let text = format!("{tree}\nparent {}\nparent {}\n\nmerge -s ours\n", store::oid_hex(&c1), store::oid_hex(&c3));
        let merge = store::put_object(ObjectType::Commit, text.as_bytes());
        assert!(receive_push("cut", c3, merge));
        assert_eq!(advance("cut"), None);
        let mut moved = Vec::new();
        let mut tip = merge;
        for i in 0..SERVED_LINE {
            tip = push(format!("d{i}").as_bytes(), Some(tip));
            votes::vote("cut", &tip, true);
            assert_eq!(advance("cut"), Some(tip));
            moved.push(tip);
        }
        // c3 fell off the line. Every commit on it withdrawn: the oldest's
        // first parents run through the merge to c1, and are not walked.
        for c in moved.iter().rev() {
            votes::vote("cut", c, false);
        }
        assert_eq!(advance("cut"), None);
        assert_eq!(serve("cut", "").status_code, 404, "not c1");
    }

    /// Deep history neither starves the fallback nor sends it there. An
    /// old approved commit with a long past, on the tip's first parents,
    /// costs its forward check a whole walk; a merge's first parents run
    /// down that past from a served commit. Neither takes the walk the
    /// fallback needs to reach an approved commit between served ones.
    /// And the authority counts a served commit by its place on the line,
    /// however long the history before it.
    #[test]
    fn deep_history_does_not_starve_the_fallback() {
        let push = gated_repo("starve");
        let mut old = push(b"root", None);
        for i in 0..APPROVAL_WALK {
            old = page_commit(format!("old {i}").as_bytes(), Some(old));
        }
        let c1 = push(b"one", Some(old));
        let c2 = push(b"two", Some(c1));
        let half = push(b"two and a half", Some(c2));
        let c3 = push(b"three", Some(half));
        votes::require("starve", 1);
        votes::vote("starve", &c2, true);
        assert_eq!(advance("starve"), Some(c2));
        votes::vote("starve", &c3, true);
        assert_eq!(advance("starve"), Some(c3));
        votes::vote("starve", &half, true);
        assert_eq!(advance("starve"), None);

        let tree = store::get_object_stored(&c1).unwrap().content();
        let tree = String::from_utf8_lossy(&tree).lines().next().unwrap().to_string();
        let text = format!("{tree}\nparent {}\nparent {}\n\nmerge -s ours\n", store::oid_hex(&c1), store::oid_hex(&c3));
        let merge = store::put_object(ObjectType::Commit, text.as_bytes());
        assert!(receive_push("starve", c3, merge));
        let d0 = push(b"d0", Some(merge));
        votes::vote("starve", &d0, true);
        assert_eq!(advance("starve"), Some(d0));
        use ic_git_types::git_side::Standing;
        let key = |c: &store::Oid| crate::mirror::commit_key(c.as_slice());
        assert_eq!(crate::graph::standings("starve", &[key(&c2)]), [Standing::Deploy(3)], "after d0, c3, half");

        // c1 approved, on the tip's first parents: no step forward.
        votes::vote("starve", &c1, true);
        assert_eq!(advance("starve"), None);
        for c in [&d0, &c3, &c2] {
            votes::vote("starve", c, false);
        }
        assert_eq!(advance("starve"), Some(half), "between c3 and c2, not c1, not nothing");
        assert_eq!(serve("starve", "").body, b"two and a half");
    }

    /// The authority keeps the served commit counted ahead of every approval
    /// behind it: ranked 0, each approved commit it would fall back to after
    /// it in its own place, whether the served commit is deep under pushes
    /// on the tip's line or a merge has taken it off that line. (Ranked by
    /// depth from the tip, or all at the served commit's place, enough
    /// approvals behind it would put it past what the authority keeps
    /// counted, and its approval would go without a ballot withdrawn.)
    #[test]
    fn the_served_commit_outranks_what_is_approved_behind_it() {
        use ic_git_types::git_side::Standing;
        let push = gated_repo("rank");
        let root = push(b"root", None);
        let mut behind = vec![root];
        for i in 0..5 {
            behind.push(push(format!("behind {i}").as_bytes(), behind.last().copied()));
        }
        let served = push(b"served", behind.last().copied());
        votes::require("rank", 1);
        votes::vote("rank", &served, true);
        assert_eq!(advance("rank"), Some(served));
        for c in &behind[1..] {
            votes::vote("rank", c, true);
        }
        let mut tip = served;
        for i in 0..3 {
            tip = push(format!("on top {i}").as_bytes(), Some(tip));
        }
        assert_eq!(advance("rank"), None);
        let key = |c: &store::Oid| crate::mirror::commit_key(c.as_slice());
        let mut keys = vec![key(&served)];
        keys.extend(behind[1..].iter().rev().map(key));
        let ranked: Vec<Standing> = (0..6).map(Standing::Deploy).collect();
        assert_eq!(crate::graph::standings("rank", &keys), ranked, "deep under pushes");

        let tree = store::get_object_stored(&root).unwrap().content();
        let tree = String::from_utf8_lossy(&tree).lines().next().unwrap().to_string();
        let text = format!("{tree}\nparent {}\nparent {}\n\nmerge -s ours\n", store::oid_hex(&root), store::oid_hex(&tip));
        let merge = store::put_object(ObjectType::Commit, text.as_bytes());
        assert!(receive_push("rank", tip, merge));
        assert_eq!(advance("rank"), None);
        assert_eq!(crate::graph::standings("rank", &keys), ranked, "off the tip's line");
    }

    /// A record from before tips were kept, buried under more pushes than
    /// the walk: the branch has only been fast-forwarded since, so its tip
    /// is taken as coming after the served commit, and an approval of it
    /// moves the site at once. A push to a tip already known adds nothing.
    #[test]
    fn a_record_from_before_tips_moves_forward() {
        let push = gated_repo("legacy");
        let c1 = push(b"one", None);
        votes::require("legacy", 1);
        votes::vote("legacy", &c1, true);
        assert_eq!(advance("legacy"), Some(c1));
        let legacy = Served { commit: Some(store::oid_hex(&c1)), ..Default::default() };
        crate::kv::set_json(&served_key("legacy"), &Some(legacy));
        let mut tip = c1;
        for i in 0..=APPROVAL_WALK {
            tip = page_commit(format!("pushed before {i}").as_bytes(), Some(tip));
        }
        store::set_ref("legacy", &store::head_target("legacy").unwrap(), tip).unwrap();
        votes::vote("legacy", &tip, true);
        assert_eq!(advance("legacy"), Some(tip));

        assert!(receive_push("legacy", tip, tip));
        assert!(receive_push("legacy", tip, tip));
        let served: Served = crate::kv::get_json(&served_key("legacy")).unwrap();
        assert_eq!(served.tips, [store::oid_hex(&tip)]);
    }

    /// The recorded commit must still be on the branch. Deleting the branch,
    /// or replacing it with history nobody approved, takes the site down; it
    /// does not leave the old approved commit live off the branch.
    #[test]
    fn an_approved_commit_off_the_branch_is_not_served() {
        let push = gated_repo("rewrite");
        let c1 = push(b"approved", None);
        votes::require("rewrite", 1);
        votes::vote("rewrite", &c1, true);
        assert_eq!(advance("rewrite"), Some(c1));

        // Deleted branch.
        let branch = store::head_target("rewrite").unwrap();
        store::delete_ref("rewrite", &branch);
        assert_eq!(advance("rewrite"), None);
        assert_eq!(serve("rewrite", "").status_code, 404);

        // Recreated with unrelated, unapproved history.
        push(b"unrelated", None);
        assert_eq!(advance("rewrite"), None);
        assert_eq!(serve("rewrite", "").status_code, 404);

        // The approved commit back on the branch serves again.
        push(b"on top", Some(c1));
        assert_eq!(advance("rewrite"), Some(c1));
        assert_eq!(serve("rewrite", "").body, b"approved");
    }

    /// The repo browser is the first page ic-git serves about itself; it
    /// must pass the same gate every attested entrypoint passes. Test-only
    /// include: the page is not part of the wasm.
    #[test]
    fn repo_browser_page_is_verifiable() {
        let page = include_bytes!("../../../browser/index.html");
        assert_eq!(unverifiable_subresource("index.html", page), None);
    }

    /// The loader is published as a site record too (docs/LOADER.md), and its
    /// own JavaScript holds "<base href=" and "<script src=" as strings.
    #[test]
    fn loader_page_is_verifiable() {
        let page = include_bytes!("../../../loader/index.html");
        assert_eq!(unverifiable_subresource("index.html", page), None);
    }

    /// What the browser reads as text is not read as markup.
    #[test]
    fn text_the_browser_never_parses_as_markup_is_not_scanned() {
        let ok = |page: &str| {
            assert_eq!(
                unverifiable_subresource("index.html", page.as_bytes()),
                None,
                "{page}"
            )
        };
        ok("<script>const s = '<base href=x>' + '<script src=y>';</script>");
        ok("<script src=a.js integrity=sha384-AAAA></script><script>'<iframe>'</script>");
        ok("<style>/* <link rel=stylesheet href=x> */</style>");
        ok("<title><base href=x></title>");
        ok("<textarea><meta http-equiv=refresh content=0></textarea>");
        ok("<SCRIPT>'<base href=x>'</Script >");
        // Only an appropriate end tag ends the body: `</scripts` is text.
        ok("<script>'</scripts><base href=x>'</script>");
        ok("<!-- a > <base href=x> -->");
        ok("<!-- <script src=x> --><p>after</p>");
        ok("<noscript>enable JavaScript</noscript><script>'<base href=x>'</script>");
        ok("<xmp><base href=x></xmp>");
        // After a closed <svg> or <select> the page is plain HTML again.
        ok("<svg></svg><script>'<base href=y>'</script>");
        ok("<select><option>a</option></select><textarea><iframe src=x></textarea>");
        // CDATA inside <svg> is text, and so is everything after <plaintext>.
        ok("<svg><![CDATA[ <base href=y> ]]></svg>");
        ok("<plaintext><script src=x></script>");
    }

    /// Every skip ends where the browser's does, and bodies are not skipped
    /// where the browser parses them as markup.
    #[test]
    fn skips_never_hide_what_the_browser_parses() {
        let refused = |page: &str| {
            assert!(
                unverifiable_subresource("index.html", page.as_bytes()).is_some(),
                "{page}"
            )
        };
        // Comments end where the tokenizer ends them.
        refused("<!-- x --!><base href=y>");
        refused("<!--><base href=y>");
        refused("<!---><base href=y>");
        refused("<!-- a --> <base href=y> -->");
        // A script body ends at its first end tag; one the browser may end
        // later (double-escaped) is refused.
        refused("<script>a</script><base href=y>");
        refused("<script><!--<script>x</script><base href=y></script>-->");
        // A body with no end tag swallows the page: refused, not skipped.
        refused("<script>'<base href=y>'");
        // Foreign content: <script> there is markup, <script/> self-closes.
        refused("<svg><script/><base href=y></svg>");
        refused("<math><style><base href=y></style></math>");
        // An end tag's quoted attribute holds its `>`: a `<!--` in it is not
        // a comment.
        refused("<p></p title=\"> <!--\"><base href=y><!-- -->");
        // Every HTML raw-text element: a `<!--` in its body is text.
        refused("<xmp><!--</xmp><base href=y>-->");
        refused("<noembed><!--</noembed><base href=y>-->");
        refused("<noframes><!--</noframes><base href=y>-->");
        refused("<noscript><!--</noscript><base href=y>-->");
        refused("<xmp><a title=\"</xmp><base href=y>\">");
        // With scripting off a noscript body is markup.
        refused("<noscript><base href=y></noscript>");
        refused("<noscript><!-- </noscript><a title=\" --><base href=y>\">");
        // Only the exact tag name is a raw-text element.
        refused("<script-x><base href=y></script>");
        refused("<title:x><base href=y></title>");
        // A legacy select parser ignores <style>, leaving its body markup.
        refused("<select><style><base href=y></style></select>");
        // CDATA is not a comment, and may hold a `<!--` and a `>`.
        refused("<svg><![CDATA[ a > <!-- ]]><base href=y> -->");
        // The tokenizer's tag name runs to whitespace, `/` or `>`, and a
        // leading `=` starts an attribute name: neither opens a quote.
        refused("<a\"b='><base href=y>'>");
        refused("<a ='><base href=y>'>");
        // Text is never read as markup, where a quote in it would swallow
        // the real tags after it: a comment or a raw-text body after a
        // closed <svg> or <select> is still one.
        refused("<svg></svg><!-- > <a title=\" --><iframe src=x></iframe><!-- \"> -->");
        refused("<svg></svg><textarea><a title=\"</textarea><iframe src=x></iframe>\"></textarea>");
        refused("<select></select><title><a title=\"</title><base href=y>\"></title>");
        refused("<svg></svg><textarea>never closed");
        // A frameset's parser ignores <textarea>, leaving its body markup,
        // and so does a template's after a <col>.
        refused("<frameset><textarea><frame src=x></textarea></frameset>");
        refused("<template><col><textarea></template><iframe src=x></textarea>");
    }

    /// Where the parse is not one `read_page` follows, the page is refused
    /// rather than guessed at -- and the simple cases around it are followed.
    #[test]
    fn refuses_where_it_cannot_follow_the_parser() {
        for bad in [
            // A tag that breaks out of foreign content.
            "<svg><p></svg>",
            // Markup in an integration point, whose content is HTML.
            "<svg><foreignObject><p>a</p></foreignObject></svg>",
            "<svg><title><b>x</b></title></svg>",
            // An end tag the <svg> does not own.
            "<div><svg></div>",
            "<svg></math><link rel=icon href=x>",
            // Anything but options in a select.
            "<select><button>a</button></select>",
            "<select><option>a</option></div></select>",
            // A script the parser may end past its first end tag.
            "<script><!-- <script> </script> --></script>",
            // A noscript body that, read as a page, ends inside an element.
            "<noscript><svg></noscript>",
            "<noscript><select></noscript>",
        ] {
            assert!(
                unverifiable_subresource("index.html", bad.as_bytes()).is_some(),
                "should refuse: {bad}"
            );
        }
        for ok in [
            "<svg viewBox=\"0 0 1 1\"><title>Icon</title><g><path d=\"M0 0\"/></g></svg><script>x()</script>",
            "<svg/><script>x()</script>",
            "<svg><svg></svg></svg><script>x()</script>",
            "<svg><![CDATA[ </svg> ]]></svg><script>x()</script>",
            "<math><mi>x</mi><mo>+</mo></math><script>x()</script>",
            "<select><optgroup><option>a</select><script>x()</script>",
            "<select><option>a</option><hr><option>b</option></select><style>b{}</style>",
            "<noscript><svg><path d=\"M0 0\"/></svg></noscript>",
        ] {
            assert_eq!(
                unverifiable_subresource("index.html", ok.as_bytes()),
                None,
                "should accept: {ok}"
            );
        }
    }

    /// What the extensions' pinned policy refuses at run time, or could not
    /// pin, is refused at publish too, so a page that publishes is a page
    /// they run -- and the look-alikes that are honest still pass.
    #[test]
    fn refuses_what_the_pinned_policy_refuses() {
        for bad in [
            "<button onclick=\"go()\">go</button>",
            "<svg><circle ONLOAD=\"x()\"/></svg>",
            "<body onload=go()>",
            "<p style=\"color: red\">x</p>",
            "<a href=\"javascript:go()\">x</a>",
            "<a href=\"  JavaScript:go()\">x</a>",
            "<a href=\"java\tscript:go()\">x</a>",
            "<a href=\"&#106;avascript:go()\">x</a>",
            "<form action=\"javascript:go()\"></form>",
            "<button formaction=\"javascript:go()\">x</button>",
            "<svg><a xlink:href=\"javascript:go()\"><text>x</text></a></svg>",
            "<link rel=\"stylesheet\" href=\"a.css\" integrity=\"sha384-abc\">",
            "<link rel=\"alternate stylesheet\" href=\"b.css\" integrity=\"sha384-abc\">",
            "<svg><script>x()</script></svg>",
            "<math><style>a{}</style></math>",
            "<style>@import url(a.css); b{}</style>",
            // A style after a closed select is read for an @import like any.
            "<select><option>a</option></select><style>@import url(a.css);</style>",
            // CSS decodes an escape in an at-rule's name; this does not.
            "<style>@\\69mport url(a.css);</style>",
            "<style>@im\\70 ort url(a.css);</style>",
            // Still inside the <svg>: the outer one, one a stray end tag did
            // not close, one whose end tag is in a comment, and one whose
            // unquoted value ends in `/`, which does not self-close.
            "<svg><svg></svg><script>x()</script></svg>",
            "<svg></math><script>x()</script></svg>",
            "<svg><!-- > </svg> --><script>x()</script></svg>",
            "<svg a=b/><script>x()</script>",
            // A script that runs, inside a template.
            "<template><script>x()</script></template>",
            // Whether a script runs turns on these values, and the browser
            // decodes a character reference in them; this does not.
            "<script language=\"&#106;avascript\">x()</script>",
            "<script for=\"&#119;indow\" event=onload>x()</script>",
            "<script src=a.js integrity=sha384-abc type=\"text/&#106;avascript\"></script>",
            // Over-refused on purpose: any attribute named on... counts as a
            // handler, since browsers keep adding event names and a list
            // would fall behind; an honest one is a rename away.
            "<div one=\"y\">x</div>",
        ] {
            assert!(
                unverifiable_subresource("index.html", bad.as_bytes()).is_some(),
                "should refuse: {bad}"
            );
        }
        for ok in [
            "<details open><summary>x</summary></details>",
            "<div data-on=\"x\">x</div>",
            "<a href=\"/search?a=1&amp;b=2\">x</a>",
            "<a href=\"https://example.com/javascript:not-a-scheme\">x</a>",
            "<form action=\"/go\"><button formaction=\"/other\">x</button></form>",
            "<style>b { color: red }</style>",
            "<svg><path d=\"M0 0\"/></svg><p>after</p>",
            // After its end tag an <svg> or <math> is closed, and what
            // follows is the page's own script and style again.
            "<svg><path d=\"M0 0\"/></svg><script>x()</script>",
            "<svg><g><path d=\"M0 0\"/></g></svg><math><mi>x</mi></math><style>b{}</style>",
            // An escaped @ in a selector starts no at-rule.
            "<style>.\\@md\\:flex { display: flex } @media print { b{} }</style>",
            // A data block does not run, in a template or out of one.
            "<template><script type=\"application/json\">{}</script><p></template><script>x()</script>",
            "<script type=\"text/plain\" src=\"a.txt\" integrity=\"sha384-abc\"></script>",
        ] {
            assert_eq!(
                unverifiable_subresource("index.html", ok.as_bytes()),
                None,
                "should accept: {ok}"
            );
        }
    }

    /// The two entrypoint shapes whose attested hash actually proves something:
    /// self-contained, or SRI-complete so the browser enforces the rest.
    #[test]
    fn accepts_self_contained_and_sri_complete_entrypoints() {
        for ok in [
            // Inline script and style are inside the attested bytes already.
            "<html><script>go()</script><style>b{}</style></html>",
            "<script src=\"app.js\" integrity=\"sha384-x\"></script>",
            // Trailing base64 padding is part of the grammar the browser keeps.
            "<script src=\"app.js\" integrity=\"sha384-abc==\"></script>",
            // Bare and single-quoted attributes, uppercase tags, attribute
            // order, and a multi-token rel all still parse.
            "<SCRIPT SRC=app.js INTEGRITY=sha384-x></SCRIPT>",
            "<link integrity='sha384-x' rel='preload modulepreload' href='m.js'>",
            // An SRI-pinned external module is enforced at the top; its import
            // chain is documented as out of the scanner's reach.
            "<script type=\"module\" src=\"m.js\" integrity=\"sha384-abc\"></script>",
            // rel values SRI does not enforce are not subresource execution
            // surfaces, so they need no integrity.
            "<link rel=\"icon\" href=\"favicon.ico\">",
            "<link rel=\"canonical\" href=\"https://example.com/\">",
            // Images and fonts are documented as out of scope.
            "<img src=\"logo.png\"><p>text</p>",
            // Markup sitting inside an unchecked tag's quoted value is inert
            // to the browser and must not block attestation.
            "<div title=\"<script src=x>\">inert</div>",
            // An apostrophe in an unquoted value is a literal byte, not an
            // open quote; the tags after it must still be seen (and this page
            // has nothing to refuse).
            "<img alt=it's src=logo.png><p>fine</p>",
            // meta/base are only refused in their page-relocating forms.
            "<meta charset=\"utf-8\"><meta name=\"viewport\" content=\"w\">",
            "<base target=\"_blank\">",
            // Comment content the browser never executes is not refused.
            "<!-- <script src=x> --><p>ok</p>",
            // Not a script: the tag name runs to whitespace, `/` or `>`.
            "<script-x src=\"a.js\"></script-x>",
        ] {
            assert_eq!(
                unverifiable_subresource("index.html", ok.as_bytes()),
                None,
                "should accept: {ok}"
            );
        }
    }

    /// Every shape where the entrypoint hash would verify while unattested
    /// bytes went unchecked -- the false GREEN this guard exists to stop.
    #[test]
    fn refuses_entrypoints_whose_hash_would_not_prove_the_page() {
        for bad in [
            // The core case: honest index.html, unattested app.js.
            "<script src=\"app.js\"></script>",
            "<script src=\"https://cdn.example.com/a.js\"></script>",
            "<link rel=\"stylesheet\" href=\"app.css\">",
            "<link rel=\"modulepreload\" href=\"m.js\">",
            // The browser starts a new attribute after `/` and after a
            // closing quote -- both of these DO carry src.
            "<script/src=app.js></script>",
            "<script data-x=\"y\"src=app.js></script>",
            // integrity= inside another attribute's value is not an attribute.
            "<script data-x=\"y integrity=sha384-q\" src=app.js></script>",
            // An unquoted apostrophe must not swallow the tags after it.
            "<img alt=it's><script src=app.js></script>",
            // SRI does not apply to these at all, so integrity= on them is a
            // promise nothing enforces -- refused even when it is present,
            // and srcdoc (a whole inline document) is refused with them.
            "<iframe src=\"child.html\"></iframe>",
            "<frameset><frame src=\"child.html\"></frameset>",
            "<object data=\"x.swf\"></object>",
            "<embed src=\"x.svg\">",
            "<iframe src=\"child.html\" integrity=\"sha384-x\"></iframe>",
            "<iframe srcdoc=\"<p>hi</p>\"></iframe>",
            // Page-relocating tags: same reason iframe is refused.
            "<base href=\"https://evil.example/\">",
            "<meta http-equiv=\"refresh\" content=\"0;url=https://x/\">",
            // The SVG script form has no SRI coverage at all.
            "<svg><script href=\"x.js\"></script></svg>",
            "<svg><script xlink:href=\"x.js\"/></svg>",
            // A src needs integrity even on what reads as a data block: a
            // type misread as one would otherwise load unchecked.
            "<script type=\"text/plain\" src=\"a.txt\"></script>",
            // An inline module imports files nothing can pin.
            "<script type=\"module\">import './app.js'</script>",
            // Speculation rules have Chrome prerender the pages they name.
            "<script type=\"speculationrules\">{\"prerender\":[{\"urls\":[\"/other.html\"]}]}</script>",
            // A substring test would have accepted both of these.
            "<script src=\"app.js\" data-integrity=\"sha384-x\"></script>",
            "<script src=\"app.js\" integrity></script>",
            // Present but unenforceable: the SRI spec makes the browser load
            // these with no check at all.
            "<script src=\"app.js\" integrity=\"\"></script>",
            "<script src=\"app.js\" integrity=\"sha384-\"></script>",
            "<script src=\"app.js\" integrity=\"lol\"></script>",
            "<link rel=\"stylesheet\" href=\"a.css\" integrity=\"md5-x\">",
            // Grammar-invalid base64: padding must be trailing, two at most,
            // never the whole value -- the browser discards each of these.
            "<script src=\"app.js\" integrity=\"sha384-====\"></script>",
            "<script src=\"app.js\" integrity=\"sha384-ab=c\"></script>",
            "<script src=\"app.js\" integrity=\"sha384-abc===\"></script>",
            // An algorithm not in lower case: browsers discard that too.
            "<script src=\"app.js\" integrity=\"SHA384-abc\"></script>",
            "<link rel=\"modulepreload\" href=\"m.js\" integrity=\"Sha384-abc\">",
            // Vertical tab is NOT whitespace to the HTML tokenizer: the VT
            // stays inside the unquoted src value, so this tag carries no
            // integrity attribute at all.
            "<script src=x\u{0B}integrity=sha384-x></script>",
            // The browser decodes character references in values; we do not,
            // so a keyword hiding behind one is refused, not compared wrong.
            "<link rel=\"style&#115;heet\" href=\"a.css\">",
            // Unparseable beats optimistic: never closed, so never checked.
            "<script src=\"app.js\"",
            "<div class=\"x",
        ] {
            assert!(
                unverifiable_subresource("index.html", bad.as_bytes()).is_some(),
                "should refuse: {bad}"
            );
        }
        // Not UTF-8: the references cannot be read, so they cannot be cleared.
        assert!(unverifiable_subresource("index.html", &[0xff, 0xfe]).is_some());
    }

    /// The scan gates on the served file's NAME: markup extensions in any
    /// case, and extensionless blobs (set_site can point the root straight at
    /// one, and nothing proves those are not pages). A known non-markup
    /// extension is exempt -- a `<script` byte sequence inside JSON or hex is
    /// data, not markup, and gating on it would refuse artifacts that are
    /// perfectly verifiable.
    #[test]
    fn scan_gates_on_served_name_not_exact_extension() {
        let looks_like_markup = b"{\"a\":\"<script src=x>\"}";
        assert_eq!(
            unverifiable_subresource("data.json", looks_like_markup),
            None
        );
        assert_eq!(unverifiable_subresource("contract.hex", b"0x6001"), None);
        assert!(unverifiable_subresource("index.htm", looks_like_markup).is_some());
        // Case must not open a hole: app.HTML renders exactly like app.html.
        assert!(unverifiable_subresource("app.HTML", looks_like_markup).is_some());
        // Extensionless entrypoint: no evidence it is not a page, so it is
        // read as one -- an HTML one, like any other.
        assert!(unverifiable_subresource("entry", looks_like_markup).is_some());
        assert_eq!(
            unverifiable_subresource("entry", b"<script>'<base href=y>'</script>"),
            None
        );
        // The dot in a directory name is not an extension.
        assert!(unverifiable_subresource("v1.2/entry", looks_like_markup).is_some());
    }

    /// An XML entrypoint is refused whatever it holds: the page is read as
    /// HTML, and XML loads code in ways that reading never sees.
    #[test]
    fn refuses_xml_entrypoints() {
        const SVG: &str = "xmlns=\"http://www.w3.org/2000/svg\"";
        for (path, page) in [
            ("logo.svg", format!("<svg {SVG}><path d=\"M0 0\"/></svg>")),
            ("logo.SVG", format!("<svg {SVG}/>")),
            ("page.xhtml", "<html xmlns=\"http://www.w3.org/1999/xhtml\"><body>x</body></html>".to_string()),
            // A stylesheet instruction: CSS, or an XSLT that rewrites the
            // whole document.
            ("logo.svg", format!("<?xml-stylesheet type=\"text/xsl\" href=\"a.xsl\"?><svg {SVG}/>")),
            // An HTML script, and a javascript: URL, under a prefix.
            (
                "logo.svg",
                format!("<svg {SVG}><h:script xmlns:h=\"http://www.w3.org/1999/xhtml\" src=\"a.js\"/></svg>"),
            ),
            (
                "logo.svg",
                format!("<svg {SVG}><a x:href=\"javascript:go()\" xmlns:x=\"http://www.w3.org/1999/xlink\"/></svg>"),
            ),
            // A script out of an entity.
            (
                "logo.svg",
                format!("<!DOCTYPE svg [<!ENTITY s \"<script href='a.js'/>\">]><svg {SVG}>&s;</svg>"),
            ),
        ] {
            assert!(
                unverifiable_subresource(path, page.as_bytes()).is_some_and(|why| why.contains("is XML")),
                "should refuse {path}: {page}"
            );
        }
    }

    /// resolve_entry (what the registry publisher attests) returns the same
    /// tip, tree path, and bytes that serve returns as the response body.
    #[test]
    fn resolve_entry_matches_served_bytes() {
        store::create_repo("site2").unwrap();
        crate::mirror::ungated_for_tests("site2");
        let index = store::put_object(ObjectType::Blob, b"<h1>site2</h1>");
        let mut root = Vec::new();
        root.extend_from_slice(b"100644 index.html\0");
        root.extend_from_slice(index.as_slice());
        let root_tree = store::put_object(ObjectType::Tree, &root);
        let commit = format!(
            "tree {}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\nmsg\n",
            store::oid_hex(&root_tree)
        );
        let commit_oid = store::put_object(ObjectType::Commit, commit.as_bytes());
        let branch = store::head_target("site2").unwrap();
        store::set_ref("site2", &branch, commit_oid).unwrap();

        // No site config: nothing to attest.
        assert!(resolve_entry("site2", "").is_none());
        set_config("site2", String::new()).unwrap();

        let (tip, served, body) = resolve_entry("site2", "").unwrap();
        assert_eq!(tip, commit_oid);
        assert_eq!(served, "index.html");
        assert_eq!(body, b"<h1>site2</h1>");
        // The attested bytes are exactly what the network serves.
        assert_eq!(serve("site2", "").body, body);
    }

    /// The root is never answered at the bare `/site/<repo>`, whose
    /// directory is every site's: a root that is a script is served as
    /// one at `/site/<repo>/`, where a service worker registered from it
    /// reaches that site alone, and the bare URL redirects there. A repo
    /// with nothing served has its miss at the bare URL, as before.
    #[test]
    fn the_bare_site_url_redirects_to_the_root() {
        store::create_repo("sw").unwrap();
        crate::mirror::ungated_for_tests("sw");
        let js = store::put_object(ObjectType::Blob, b"self.onfetch = () => {}");
        let mut root = b"100644 sw.js\0".to_vec();
        root.extend_from_slice(js.as_slice());
        let tree = store::put_object(ObjectType::Tree, &root);
        let text = format!("tree {}\n\nsw\n", store::oid_hex(&tree));
        let commit = store::put_object(ObjectType::Commit, text.as_bytes());
        store::set_ref("sw", &store::head_target("sw").unwrap(), commit).unwrap();
        assert_eq!(serve_url("/site/sw").unwrap().status_code, 404, "nothing served yet");
        set_config("sw", "sw.js".to_string()).unwrap();

        let root = serve_url("/site/sw/").unwrap();
        assert_eq!(root.status_code, 200);
        assert_eq!(root.body, b"self.onfetch = () => {}");
        assert!(root.headers.iter().any(|(k, v)| k == "Content-Type" && v.starts_with("text/javascript")));
        let bare = serve_url("/site/sw").unwrap();
        assert_eq!(bare.status_code, 308);
        assert!(bare.headers.iter().any(|(k, v)| k == "Location" && v == "/site/sw/"));
        assert!(!bare.headers.iter().any(|(k, _)| k == "X-Ic-Git-Commit"), "no page's provenance on the redirect");
        assert_eq!(serve_url("/site").unwrap().status_code, 404);
        assert_eq!(serve_url("/site/").unwrap().status_code, 404);
        assert!(serve_url("/elsewhere").is_none());
    }

    #[test]
    fn content_types_by_extension() {
        assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type("a/b.wasm"), "application/wasm");
        assert_eq!(content_type("noext"), "application/octet-stream");
        // What the Curve and Gitcoin builds ship beside their scripts.
        for (path, ct) in [
            ("modern-era-bold.otf", "font/otf"),
            ("a.ttf", "font/ttf"),
            ("ModernEra-Regular.woff", "font/woff"),
            ("a.woff2", "font/woff2"),
            ("sitemap.xml", "application/xml"),
            ("terms.pdf", "application/pdf"),
            ("a.webp", "image/webp"),
            ("a.avif", "image/avif"),
            ("a.mp4", "video/mp4"),
            ("a.webm", "video/webm"),
            ("a.mp3", "audio/mpeg"),
        ] {
            assert_eq!(content_type(path), ct, "{path}");
        }
    }

    /// A site in a fresh repo of the files given, at the root.
    fn site_of(repo: &str, files: &[(&str, &[u8])]) -> store::Oid {
        store::create_repo(repo).unwrap();
        crate::mirror::ungated_for_tests(repo);
        let mut t = Vec::new();
        let mut files = files.to_vec();
        files.sort_by_key(|(name, _)| *name);
        for (name, body) in files {
            let oid = store::put_object(ObjectType::Blob, body);
            t.extend_from_slice(format!("100644 {name}\0").as_bytes());
            t.extend_from_slice(oid.as_slice());
        }
        let root = store::put_object(ObjectType::Tree, &t);
        let commit = format!("tree {}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\nmsg\n", store::oid_hex(&root));
        let commit = store::put_object(ObjectType::Commit, commit.as_bytes());
        store::set_ref(repo, &store::head_target(repo).unwrap(), commit).unwrap();
        set_config(repo, String::new()).unwrap();
        commit
    }

    fn header<'a>(res: &'a HttpResponse, name: &str) -> Option<&'a str> {
        res.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// The chunk a request names is the one the gateway asks for after
    /// the first, `bytes=<n>-` at a chunk's start, and nothing else.
    #[test]
    fn the_chunk_asked_is_read_from_the_gateways_range_alone() {
        let at = |n: usize| format!("bytes={n}-");
        assert_eq!(chunk_asked(None), 0);
        assert_eq!(chunk_asked(Some(&at(0))), 0);
        assert_eq!(chunk_asked(Some(&at(CHUNK))), 1);
        assert_eq!(chunk_asked(Some(&at(17 * CHUNK))), 17);
        for other in [
            at(CHUNK + 1),
            at(CHUNK - 1),
            format!("bytes=0{CHUNK}-"),
            format!("bytes={CHUNK}-{}", 2 * CHUNK - 1),
            format!("bytes=-{CHUNK}"),
            format!("items={CHUNK}-"),
            format!(" bytes={CHUNK}-"),
            format!("bytes={CHUNK}-, {}-", 2 * CHUNK),
            format!("bytes=+{CHUNK}-"),
            "bytes=-".to_string(),
            "bytes=99999999999999999999-".to_string(),
        ] {
            assert_eq!(chunk_asked(Some(&other)), 0, "{other}");
        }
    }

    /// A file past one answer is served in chunks of `CHUNK`: 206 with
    /// its place in the whole, the first to a request that names none,
    /// and the chunks are the file. A chunk past the last is the first;
    /// a file past `MAX_FILE` is the 413; one of `MAX_BODY` is whole.
    #[test]
    fn a_file_past_one_answer_is_served_in_chunks() {
        let total = 2 * CHUNK + 7;
        let big: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let edge = vec![7u8; MAX_BODY];
        let commit = site_of("chunky", &[("app.js", &big), ("edge.bin", &edge), ("index.html", b"<h1>c</h1>")]);
        let mut whole = Vec::new();
        for i in 0..3 {
            let res = serve_chunk("chunky", "app.js", i);
            assert_eq!(res.status_code, 206, "{i}");
            let start = i * CHUNK;
            let end = (start + CHUNK).min(total) - 1;
            assert_eq!(header(&res, "Content-Range"), Some(format!("bytes {start}-{end}/{total}").as_str()));
            assert_eq!(header(&res, "Content-Type"), Some("text/javascript; charset=utf-8"));
            assert_eq!(header(&res, "X-Ic-Git-Path"), Some("app.js"));
            assert_eq!(header(&res, "X-Ic-Git-Commit"), Some(store::oid_hex(&commit).as_str()));
            whole.extend_from_slice(&res.body);
        }
        assert_eq!(whole, big);
        assert_eq!(serve("chunky", "app.js").body, serve_chunk("chunky", "app.js", 0).body);
        assert_eq!(serve_chunk("chunky", "app.js", 3).body, serve_chunk("chunky", "app.js", 0).body);
        assert_eq!(chunks_of(total), 3);
        // At one answer's size, whole, and a Range changes nothing.
        let res = serve_chunk("chunky", "edge.bin", 1);
        assert_eq!((res.status_code, res.body.len(), header(&res, "Content-Range")), (200, MAX_BODY, None));
        assert_eq!(chunks_of(MAX_BODY), 1);
        assert_eq!(serve_chunk("chunky", "index.html", 1).body, b"<h1>c</h1>");
        // The canister host and a domain answer the same chunks.
        assert_eq!(serve_url_chunk("/site/chunky/app.js", 2).unwrap().body, serve_chunk("chunky", "app.js", 2).body);
        assert_eq!(serve_at_domain_chunk("chunky", "app.js", 2).body, serve_chunk("chunky", "app.js", 2).body);
        // Past `MAX_FILE`: refused, the walk of the bundle without
        // inflating it.
        assert_eq!(chunks_of(MAX_FILE), MAX_FILE.div_ceil(CHUNK));
        assert_eq!(chunks_of(MAX_FILE + 1), 1);
        site_of("huge", &[("huge.bin", &vec![0u8; MAX_FILE + 1])]);
        assert_eq!(serve("huge", "huge.bin").status_code, 413);
        let b = bundle("huge", 10).unwrap();
        let (all, blob) = b.answers("huge", &b.pages[0]);
        assert_eq!((all.len(), all[0].status_code, blob), (1, 413, None));
    }

    /// A bundle's `200.html` answers every miss with 200: a deep link of
    /// a single-page app, at the canister host and at a domain, naming
    /// itself as the path served. Without one, or with one too large for
    /// one answer, a miss is the 404.
    #[test]
    fn a_fallback_page_answers_every_miss() {
        let app = b"<div id=root></div>";
        site_of("spa", &[("200.html", app), ("index.html", app), ("main.js", b"1")]);
        for path in ["deep/link", "deep/link/", "nope.js", "main.js/", "a//b"] {
            let res = serve("spa", path);
            assert_eq!((res.status_code, res.body.as_slice()), (200, app.as_slice()), "{path}");
            assert_eq!(header(&res, "X-Ic-Git-Path"), Some("200.html"), "{path}");
            assert_eq!(miss("spa").body, res.body);
        }
        assert_eq!(serve_url("/site/spa/deep/link").unwrap().status_code, 200);
        assert_eq!(serve_at_domain("spa", "deep/link").status_code, 200);
        assert_eq!(serve("spa", "main.js").body, b"1");
        // No fallback: the 404.
        site_of("plain", &[("index.html", app)]);
        assert_eq!(serve("plain", "deep/link").status_code, 404);
        assert_eq!(miss("plain").status_code, 404);
        // Too large for one answer: not a fallback.
        site_of("wide", &[("200.html", &vec![b' '; MAX_BODY + 1]), ("index.html", app)]);
        assert_eq!(serve("wide", "deep/link").status_code, 404);
        // Under a site root, the root's own.
        let mut root = Vec::new();
        let page = store::put_object(ObjectType::Blob, b"under");
        root.extend_from_slice(b"100644 200.html\0");
        root.extend_from_slice(page.as_slice());
        let dist = store::put_object(ObjectType::Tree, &root);
        let mut top = Vec::new();
        top.extend_from_slice(b"40000 dist\0");
        top.extend_from_slice(dist.as_slice());
        let top = store::put_object(ObjectType::Tree, &top);
        let commit = format!("tree {}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\nmsg\n", store::oid_hex(&top));
        let commit = store::put_object(ObjectType::Commit, commit.as_bytes());
        store::set_ref("plain", &store::head_target("plain").unwrap(), commit).unwrap();
        set_config("plain", "dist".into()).unwrap();
        let res = serve("plain", "x/y");
        assert_eq!((res.status_code, header(&res, "X-Ic-Git-Path")), (200, Some("dist/200.html")));
    }

    /// A fallback page is read once for every miss in a row, the
    /// certifier's when it asks at each path a domain's site has; one too
    /// large for an answer is never read whole; and a new page is read
    /// as soon as it is the one served.
    #[test]
    fn a_fallback_page_is_read_once_and_one_too_large_never() {
        let reads = || FALLBACK_READS.with(|n| n.get());
        let app = b"<div id=root></div>";
        site_of("spa", &[("200.html", app), ("index.html", app)]);
        let first = serve_url("/site/spa/missing-0").unwrap();
        for i in 1..200 {
            let res = serve_url(&format!("/site/spa/missing-{i}")).unwrap();
            assert_eq!((res.status_code, &res.headers, &res.body), (first.status_code, &first.headers, &first.body));
        }
        assert_eq!((first.status_code, reads()), (200, 1));
        site_of("wide", &[("200.html", &vec![b' '; MAX_BODY + 1]), ("index.html", app)]);
        for i in 0..200 {
            assert_eq!(serve("wide", &format!("missing-{i}")).status_code, 404);
        }
        assert_eq!(reads(), 1);
        // A push of another page: its own, read once.
        let page = store::put_object(ObjectType::Blob, b"<p>new</p>");
        let mut t = Vec::new();
        t.extend_from_slice(b"100644 200.html\0");
        t.extend_from_slice(page.as_slice());
        let t = store::put_object(ObjectType::Tree, &t);
        let commit = format!("tree {}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\nmsg\n", store::oid_hex(&t));
        let commit = store::put_object(ObjectType::Commit, commit.as_bytes());
        store::set_ref("spa", &store::head_target("spa").unwrap(), commit).unwrap();
        assert_eq!(serve("spa", "deep").body, b"<p>new</p>");
        assert_eq!(serve("spa", "deeper").body, b"<p>new</p>");
        assert_eq!(reads(), 2);
    }

    /// The JS port (`readPage` in core/verifier.js) refuses the same pages,
    /// for the same reason: `node tools/walk-fuzz.mjs --rust` writes random
    /// pages with the port's verdicts, as `<hex page> <hex reason>` lines,
    /// names the file in WALK_FUZZ and runs this.
    #[test]
    #[ignore = "run by tools/walk-fuzz.mjs --rust"]
    fn agrees_with_the_js_port_on_random_pages() {
        let path = std::env::var("WALK_FUZZ").expect("WALK_FUZZ names the file walk-fuzz.mjs wrote");
        let unhex = |h: &str| -> Vec<u8> {
            (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
        };
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let (page, js) = line.split_once(' ').unwrap();
            let (page, js) = (unhex(page), String::from_utf8(unhex(js)).unwrap());
            let rs = unverifiable_subresource("index.html", &page).unwrap_or_default();
            assert_eq!(rs, js, "on {:?}", String::from_utf8_lossy(&page));
        }
    }
}
