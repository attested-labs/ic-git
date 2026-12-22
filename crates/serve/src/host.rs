//! A site host's interface (canisters/site, docs/LARGE_SITES.md section
//! 1): what the git canister, its only controller, sends it, and what it
//! says of itself. The git canister copies a site there in three steps:
//!
//! 1. `missing`: which of the bundle's blobs the host lacks. Bodies are
//!    kept by blob id, so a commit that changes one file sends one file.
//! 2. `put`: each missing blob, a chunk (`crate::CHUNK`) a call, under the
//!    2 MiB a message between subnets may carry. The host checks a blob's
//!    id over its bytes once it has them all.
//! 3. `stage`, then `commit`: the bundle's pages, in batches, and the
//!    commit they are, with the hash of the pages (`manifest_hash`). The
//!    host serves the commit once it has certified it all, and until then
//!    the one before.

use candid::{CandidType, Principal};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};

/// One URL of a site: the page the git canister's walk of the bundle
/// found (crates/git site.rs `Bundle`), so both serve the same URLs.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// The URL's path after its first `/`: "" for the root, a file's
    /// path under the site's root, a directory's with and without its
    /// trailing slash (each answered with its index.html).
    pub url: String,
    /// The file's location in the commit's tree (`X-Ic-Git-Path`).
    pub path: String,
    /// The blob's git id, 20 bytes.
    pub oid: ByteBuf,
    pub size: u64,
}

/// Chunk `chunk` of blob `oid`, of `size` bytes.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct Put {
    pub oid: ByteBuf,
    pub size: u64,
    pub chunk: u32,
    pub bytes: ByteBuf,
}

/// Pages for the next commit; `reset` starts the list over.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct Stage {
    pub reset: bool,
    pub pages: Vec<Page>,
}

/// Serve `commit` of `repo`: the pages staged, `pages` of them, whose
/// hash is `manifest`.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct Commit {
    pub repo: String,
    pub commit: String,
    pub pages: u32,
    pub manifest: ByteBuf,
}

/// What a site host serves and holds, as `status` reports it.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Status {
    /// The canister that installed it: the git canister.
    pub git_canister: Option<Principal>,
    pub repo: Option<String>,
    /// The commit it serves.
    pub commit: Option<String>,
    pub pages: u32,
    /// The commit it is certifying, to serve once that is done.
    pub next: Option<String>,
    /// Blobs held, and their bytes.
    pub blobs: u64,
    pub bytes: u64,
    /// Why the last commit was refused, or the served one lost its
    /// headers file after an upgrade.
    pub error: Option<String>,
    pub cycles: u128,
    /// Its memory, heap and stable, in bytes: what the IC charges it for.
    pub memory: u64,
    /// When its module was installed or last upgraded, in ns since 1970.
    pub installed: u64,
}

/// The hash a commit names its pages by: SHA-256 over each page's URL,
/// path, blob id (hex) and size, in order, each page a line.
pub fn manifest_hash(pages: &[Page]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in pages {
        h.update(p.url.as_bytes());
        h.update([0]);
        h.update(p.path.as_bytes());
        h.update([0]);
        h.update(hex::encode(&p.oid).as_bytes());
        h.update([0]);
        h.update(p.size.to_string().as_bytes());
        h.update(b"\n");
    }
    h.finalize().into()
}

/// What a site host answers at `/.well-known/ic-git-site`: the repo, the
/// commit and the git canister, for a verifier.
pub const WELL_KNOWN: &str = "/.well-known/ic-git-site";

/// Where a site host lists its domains, one per line, for the IC's
/// boundary nodes, which register a domain for a canister only if the
/// canister lists it there.
pub const DOMAINS: &str = "/.well-known/ic-domains";

/// Whether a page's URL (`Page::url`, the path after the first `/`) is
/// one a site host answers itself, or is under one: `WELL_KNOWN` and
/// `DOMAINS`. A commit's file there is no page of the site. The git
/// canister sends none (site_hosts.rs `pages`), and a host certifies and
/// serves none whatever it is sent (canisters/site serve.rs), each
/// without leaning on the other.
///
/// Until 2026-12 such a file was certified at its URL beside the host's
/// own answer, under the same expression. The host never served it (its
/// own answers are routed first), but the leaf was in the tree: a
/// replica that lies could answer `/.well-known/ic-git-site` with the
/// file and a witness for it, and a verifier that reads the host's repo
/// and commit there took the host for another repo's (an audit medium).
///
/// The URL is compared as the serving looks a page up: by the request's
/// path percent-decoded (`crate::request_path`), in the case it is
/// written in. A URL that only decodes to one of the two is refused with
/// them, so no reading of a path finds a tenant's file there. Under one
/// counts too: a directory of the name is answered at the bare URL (its
/// index.html), and nothing of a site belongs below an answer of the
/// host's.
pub fn reserved(url: &str) -> bool {
    let own = |url: &str| {
        [WELL_KNOWN, DOMAINS].iter().any(|own| {
            let own = &own[1..];
            url.strip_prefix(own).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    };
    own(url) || urlencoding::decode(url).is_ok_and(|decoded| own(&decoded))
}

/// The most domains a site has (the git canister's limit,
/// `MAX_SITE_DOMAINS`), and so the most a site host takes.
pub const MAX_DOMAINS: usize = 8;

/// Whether `name` is a domain as the git canister keeps one: checked
/// there in full (ic_git_types::domains); here only its form, so a
/// file of domains is one name a line. Lowercase letters, digits,
/// hyphens and dots, at most 253 bytes, at least two labels, none empty.
pub fn domain_form(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|l| !l.is_empty() && l.len() <= 63)
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

/// The domains file: each name a line, sorted, no repeats.
pub fn domains_file(domains: &[String]) -> String {
    let mut all = domains.to_vec();
    all.sort();
    all.dedup();
    all.into_iter().map(|d| d + "\n").collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hosts_own_urls_are_no_page_s() {
        for url in [
            ".well-known/ic-git-site",
            ".well-known/ic-domains",
            ".well-known/ic-git-site/",
            ".well-known/ic-git-site/index.html",
            ".well-known/ic-domains/x/y",
            ".well-known/ic-git%2Dsite",
            ".well-known%2Fic-domains",
            "%2Ewell-known/ic-domains/",
        ] {
            assert!(reserved(url), "{url}");
        }
        // Anything else under .well-known is the site's, and so is a name
        // that only starts as one of the two, or differs in case (the
        // serving matches a path as it is written).
        for url in ["", "index.html", ".well-known", ".well-known/", ".well-known/walletconnect.txt", ".well-known/ic-git-site.json", ".well-known/ic-domainsx", ".Well-Known/ic-git-site", "a/.well-known/ic-git-site", "%FF"] {
            assert!(!reserved(url), "{url}");
        }
    }

    #[test]
    fn the_manifest_is_its_pages_in_order() {
        let page = |url: &str| Page { url: url.into(), path: format!("dist/{url}"), oid: ByteBuf::from(vec![1; 20]), size: 3 };
        let a = manifest_hash(&[page("a"), page("b")]);
        assert_eq!(a, manifest_hash(&[page("a"), page("b")]));
        assert_ne!(a, manifest_hash(&[page("b"), page("a")]));
        assert_ne!(a, manifest_hash(&[page("a")]));
        let mut big = page("a");
        big.size = 4;
        assert_ne!(a, manifest_hash(&[big, page("b")]));
    }
}
