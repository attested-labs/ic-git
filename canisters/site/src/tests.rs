use super::*;
use ic_git_serve::host::Page;
use ic_git_serve::{CHUNK, MAX_BODY};

fn oid_of(body: &[u8]) -> Vec<u8> {
    let mut h = sha1_checked::Sha1::new();
    sha1_checked::Digest::update(&mut h, format!("blob {}\0", body.len()).as_bytes());
    sha1_checked::Digest::update(&mut h, body);
    h.try_finalize().hash().to_vec()
}

fn git() -> Principal {
    Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap()
}

fn fresh() {
    store::reset_for_tests();
    serve::STEP_PAGES.with(|p| p.set(usize::MAX));
    store::save(&store::State { git_canister: Some(git()), ..Default::default() });
    serve::restart();
}

/// Put a body whole, chunk by chunk.
fn upload(body: &[u8]) -> Vec<u8> {
    let oid = oid_of(body);
    let n = ic_git_serve::chunk_count(body.len());
    for i in 0..n {
        let span = ic_git_serve::chunk_span(body.len(), i);
        let whole = store::put(Put { oid: ByteBuf::from(oid.clone()), size: body.len() as u64, chunk: i as u32, bytes: ByteBuf::from(body[span].to_vec()) }).unwrap();
        assert_eq!(whole, i + 1 == n);
    }
    oid
}

fn page(url: &str, path: &str, body: &[u8]) -> Page {
    Page { url: url.into(), path: path.into(), oid: ByteBuf::from(upload(body)), size: body.len() as u64 }
}

fn release(commit: &str, pages: Vec<Page>) -> Result<bool, String> {
    let n = pages.len() as u32;
    let manifest = ByteBuf::from(manifest_hash(&pages).to_vec());
    stage_pages(Stage { reset: true, pages })?;
    commit_staged(git(), Commit { repo: "web".into(), commit: commit.repeat(40 / commit.len()), pages: n, manifest })
}

fn get(path: &str) -> HttpResponse {
    serve::http_request(path, "GET", None)
}

fn header<'a>(res: &'a HttpResponse, name: &str) -> Option<&'a str> {
    res.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

#[test]
fn a_blob_is_taken_whole_and_checked() {
    fresh();
    let body = vec![7u8; CHUNK + 10];
    let oid = oid_of(&body);
    let put = |chunk: u32, bytes: Vec<u8>, size: u64| store::put(Put { oid: ByteBuf::from(oid.clone()), size, chunk, bytes: ByteBuf::from(bytes) });
    assert!(put(2, vec![7; 10], body.len() as u64).unwrap_err().contains("past them"));
    assert!(put(1, vec![7; 9], body.len() as u64).unwrap_err().contains("not 9"));
    assert!(!put(1, vec![7; 10], body.len() as u64).unwrap());
    assert!(!store::has(&oid, body.len() as u64));
    assert!(put(0, vec![7; CHUNK], body.len() as u64).unwrap());
    assert!(store::has(&oid, body.len() as u64));
    assert!(put(0, vec![7; CHUNK], body.len() as u64).unwrap(), "again: whole already");

    // Bytes that are not the blob named are dropped, chunks and all.
    let wrong = oid_of(b"something else");
    let e = store::put(Put { oid: ByteBuf::from(wrong.clone()), size: 3, chunk: 0, bytes: ByteBuf::from(b"abc".to_vec()) }).unwrap_err();
    assert!(e.contains("not"), "{e}");
    assert!(store::blob(&wrong).is_none() && store::chunk(&wrong, 0).is_none());
    assert!(missing(vec![(ByteBuf::from(oid.clone()), body.len() as u64), (ByteBuf::from(wrong.clone()), 3)]) == vec![ByteBuf::from(wrong)]);
}

#[test]
fn a_commit_is_served_and_certified() {
    fresh();
    // Before any commit: one certified 404 everywhere.
    assert_eq!(get("/").status_code, 404);
    assert!(serve::certified("/anything", "GET", None));

    let big: Vec<u8> = (0..2 * CHUNK + 100).map(|i| (i % 251) as u8).collect();
    let pages = vec![
        page("", "dist/index.html", b"<h1>home</h1>"),
        page("index.html", "dist/index.html", b"<h1>home</h1>"),
        page("app.js", "dist/app.js", &big),
        page("docs", "dist/docs/index.html", b"<p>docs</p>"),
        page("docs/", "dist/docs/index.html", b"<p>docs</p>"),
        page("200.html", "dist/200.html", b"<div id=app></div>"),
        page("_headers", "dist/_headers", b"/*\n  Content-Security-Policy: default-src 'self'\n/app.js\n  Cache-Control: max-age=60\n"),
    ];
    assert_eq!(release("ab", pages), Ok(true));

    let home = get("/");
    assert_eq!(home.status_code, 200);
    assert_eq!(home.body, b"<h1>home</h1>");
    assert_eq!(header(&home, "X-Ic-Git-Commit"), Some("ab".repeat(20).as_str()));
    assert_eq!(header(&home, "X-Ic-Git-Path"), Some("dist/index.html"));
    assert_eq!(header(&home, "X-Ic-Git-Repo"), Some("web"));
    assert_eq!(header(&home, "Content-Security-Policy"), Some("default-src 'self'"), "the site's own, not the sandbox");
    assert_eq!(header(&home, "Cache-Control"), Some("no-cache"));
    for url in ["/", "/index.html", "/docs", "/docs/", "/200.html", "/.well-known/ic-git-site", "/nope", "/docs//x"] {
        assert!(serve::certified(url, "GET", None), "{url}");
    }

    // The large file: chunk by chunk, each certified for its Range.
    let first = get("/app.js");
    assert_eq!(first.status_code, 206);
    assert_eq!(first.body, big[..CHUNK]);
    assert_eq!(header(&first, "Content-Range"), Some(format!("bytes 0-{}/{}", CHUNK - 1, big.len()).as_str()));
    assert_eq!(header(&first, "Cache-Control"), Some("max-age=60"));
    for i in 1..3 {
        let range = format!("bytes={}-", i * CHUNK);
        let res = serve::http_request("/app.js", "GET", Some(&range));
        assert_eq!(res.body, big[ic_git_serve::chunk_span(big.len(), i)]);
        for method in ["GET", "HEAD"] {
            assert!(serve::certified("/app.js", method, Some(&range)), "{i} {method}");
        }
    }
    assert_eq!(serve::http_request("/app.js", "GET", Some(&format!("bytes={}-", 9 * CHUNK))).body, big[..CHUNK], "past the last: the first");

    // A miss is the fallback page; _headers itself is not served.
    for miss in ["/nope", "/_headers", "/docs//x"] {
        let res = get(miss);
        assert_eq!((res.status_code, res.body.as_slice()), (200, &b"<div id=app></div>"[..]), "{miss}");
    }
    let wk = get("/.well-known/ic-git-site");
    let v: serde_json::Value = serde_json::from_slice(&wk.body).unwrap();
    assert_eq!(v["repo"], "web");
    assert_eq!(v["commit"], "ab".repeat(20));
    assert_eq!(v["git_canister"], git().to_text());

    // An upgrade certifies it again from stable memory.
    serve::restart();
    assert_eq!(get("/docs/").body, b"<p>docs</p>");
    assert!(serve::certified("/docs/", "GET", None) && serve::certified("/app.js", "HEAD", Some(&format!("bytes={CHUNK}-"))));
    let st = status_now();
    assert_eq!((st.pages, st.next, st.error), (7, None, None));
}

/// A browser asks for a file whose name needs escaping (Next.js names its
/// dynamic routes' folders `[param]`) percent-encoded; the gateway checks
/// the answer at the decoded path, and the host reads the page there too.
#[test]
fn a_page_is_found_by_its_decoded_path() {
    fresh();
    let pages = vec![
        page("", "out/index.html", b"<h1>home</h1>"),
        page("[pool]/layout.js", "out/[pool]/layout.js", b"export const pool = 1;"),
        page("a b.txt", "out/a b.txt", b"spaced"),
        page("200.html", "out/200.html", b"<div id=app></div>"),
    ];
    assert_eq!(release("cd", pages), Ok(true));
    for url in ["/%5Bpool%5D/layout.js", "/%5bpool%5d/layout.js?v=1", "/[pool]/layout.js"] {
        let res = get(url);
        assert_eq!((res.status_code, res.body.as_slice()), (200, &b"export const pool = 1;"[..]), "{url}");
        assert_eq!(header(&res, "X-Ic-Git-Path"), Some("out/[pool]/layout.js"), "{url}");
    }
    assert!(serve::certified("/[pool]/layout.js", "GET", None), "certified at the path the gateway checks");
    assert_eq!(get("/a%20b.txt").body, b"spaced");
    assert!(serve::certified("/a b.txt", "GET", None));
    // An escape that is not UTF-8 is no page: the fallback.
    assert_eq!(get("/%FF").body, b"<div id=app></div>");
}

#[test]
fn a_large_commit_is_served_once_it_is_certified_whole() {
    fresh();
    assert_eq!(release("aa", vec![page("", "index.html", b"one"), page("a", "a", b"a1")]), Ok(true));
    serve::STEP_PAGES.with(|p| p.set(1));
    let next = vec![page("", "index.html", b"two"), page("b", "b", b"b2"), page("c", "c", b"c2")];
    assert_eq!(release("bb", next), Ok(false));
    // The commit before is served, certified, until the steps end.
    assert_eq!(get("/").body, b"one");
    assert!(serve::certified("/", "GET", None) && serve::certified("/a", "GET", None));
    assert_eq!(status_now().next, Some("bb".repeat(20)));
    // Its blobs are kept while it is served.
    assert!(store::has(&oid_of(b"a1"), 2));
    while !serve::run_timer_for_tests() {}
    assert_eq!(get("/").body, b"two");
    assert!(serve::certified("/c", "GET", None));
    assert_eq!(get("/a").status_code, 404, "no fallback page: the 404");
    assert!(serve::certified("/a", "GET", None));
    // What only the commit before had is gone.
    assert!(!store::has(&oid_of(b"a1"), 2) && !store::has(&oid_of(b"one"), 3));
    assert_eq!(status_now().blobs, 3);
}

#[test]
fn a_commit_out_of_form_is_refused() {
    fresh();
    let a = page("", "index.html", b"a");
    // Not what was staged.
    stage_pages(Stage { reset: true, pages: vec![a.clone()] }).unwrap();
    let wrong = Commit { repo: "web".into(), commit: "cc".repeat(20), pages: 1, manifest: ByteBuf::from(vec![0; 32]) };
    assert!(commit_staged(git(), wrong).unwrap_err().contains("not the ones named"));
    let two = Commit { repo: "web".into(), commit: "cc".repeat(20), pages: 2, manifest: ByteBuf::from(manifest_hash(&[a.clone()]).to_vec()) };
    assert!(commit_staged(git(), two).unwrap_err().contains("1 pages are staged"));
    // A blob not here.
    let absent = Page { url: "x".into(), path: "x".into(), oid: ByteBuf::from(oid_of(b"never sent")), size: 10 };
    assert!(release("dd", vec![a.clone(), absent]).unwrap_err().contains("is not here"));
    // Two pages at one URL, a headers file out of form.
    assert!(release("dd", vec![a.clone(), a.clone()]).unwrap_err().contains("two pages"));
    let bad = page("_headers", "_headers", b"/*\n  Content-Type: text/plain\n");
    assert!(release("dd", vec![a.clone(), bad]).unwrap_err().contains("not a header a site sets"));
    assert!(status_now().error.is_some());
    assert_eq!(get("/").status_code, 404, "still nothing served");
    // A copy left unfinished is dropped at the next commit.
    let half = vec![1u8; CHUNK + 1];
    store::put(Put { oid: ByteBuf::from(oid_of(&half)), size: half.len() as u64, chunk: 0, bytes: ByteBuf::from(half[..CHUNK].to_vec()) }).unwrap();
    assert_eq!(release("ee", vec![a]), Ok(true));
    assert!(store::blob(&oid_of(&half)).is_none());
    assert_eq!(status_now().error, None);
}

#[test]
fn the_fallback_is_one_answer_at_most() {
    fresh();
    let big = vec![b'x'; MAX_BODY + 1];
    assert_eq!(release("ff", vec![page("", "index.html", b"i"), page("200.html", "200.html", &big)]), Ok(true));
    assert_eq!(get("/nope").status_code, 404, "a 200.html past one answer is no fallback");
    assert!(serve::certified("/nope", "GET", None));
}

/// A site host takes a blob of at most the git canister's largest object
/// (64 MiB): its id is checked in the update that completes it, over the
/// blob whole. One that size completes; one byte more is refused at its
/// first chunk, before anything is stored.
#[test]
fn a_blob_is_at_most_the_git_canisters_largest_object() {
    fresh();
    assert_eq!(store::MAX_BLOB, 64 << 20);
    let body: Vec<u8> = (0..store::MAX_BLOB as usize).map(|i| (i % 251) as u8).collect();
    assert_eq!(ic_git_serve::chunk_count(body.len()), 36);
    let oid = upload(&body);
    assert!(store::has(&oid, body.len() as u64));
    let past = store::put(Put { oid: ByteBuf::from(vec![1; 20]), size: store::MAX_BLOB + 1, chunk: 0, bytes: ByteBuf::from(vec![0; CHUNK]) });
    assert!(past.unwrap_err().contains("past the 67108864"));
    assert_eq!(store::held().0, 1);
}

/// The domains the git canister names are listed at
/// `/.well-known/ic-domains`, certified, with or without a commit, and a
/// change takes the old list's entry out of the tree.
#[test]
fn its_domains_are_listed_and_certified() {
    fresh();
    let domains = |res: &HttpResponse| String::from_utf8(res.body.clone()).unwrap();
    let file = get("/.well-known/ic-domains");
    assert_eq!((file.status_code, domains(&file).as_str()), (200, ""));
    assert!(serve::certified("/.well-known/ic-domains", "GET", None));

    set_domains_now(vec!["www.app.example".into(), "app.example".into()]).unwrap();
    let file = get("/.well-known/ic-domains");
    assert_eq!(domains(&file), "app.example\nwww.app.example\n");
    assert!(serve::certified("/.well-known/ic-domains", "GET", None), "before any commit");
    assert_eq!(get("/").status_code, 404, "the site is not served before its commit");

    release("a", vec![page("", "index.html", b"<h1>hi</h1>")]).unwrap();
    assert_eq!(get("/").body, b"<h1>hi</h1>");
    assert_eq!(domains(&get("/.well-known/ic-domains")), "app.example\nwww.app.example\n", "a commit keeps them");
    assert!(serve::certified("/.well-known/ic-domains", "GET", None));

    // A new list: the old one's entry is out of the tree, so the tree
    // holds the file's one answer.
    set_domains_now(vec!["app.example".into()]).unwrap();
    assert_eq!(domains(&get("/.well-known/ic-domains")), "app.example\n");
    assert!(serve::certified("/.well-known/ic-domains", "GET", None));
    assert!(serve::certified("/", "GET", None), "and the site's pages stay certified");

    // Kept through an upgrade.
    serve::restart();
    assert_eq!(domains(&get("/.well-known/ic-domains")), "app.example\n");
    assert!(serve::certified("/.well-known/ic-domains", "GET", None));

    // Only names, and at most the site's limit.
    assert!(set_domains_now(vec!["App.example".into()]).unwrap_err().contains("not a domain"));
    assert!(set_domains_now(vec!["a.example\nb.example".into()]).unwrap_err().contains("not a domain"));
    assert!(set_domains_now(vec!["localhost".into()]).unwrap_err().contains("not a domain"));
    let nine: Vec<String> = (0..9).map(|i| format!("d{i}.example")).collect();
    assert!(set_domains_now(nine).unwrap_err().contains("at most 8"));
    assert_eq!(domains(&get("/.well-known/ic-domains")), "app.example\n", "a refused list changes nothing");

    // Cleared, the host still lists them: they are the site's, served
    // again at its next commit.
    clear_now();
    assert_eq!(domains(&get("/.well-known/ic-domains")), "app.example\n");
    assert!(serve::certified("/.well-known/ic-domains", "GET", None));
}

/// A tree that holds two answers at one path could be shown with either:
/// after a change of the domains the old file must not be witnessed.
#[test]
fn the_old_domains_file_is_not_certified() {
    fresh();
    set_domains_now(vec!["old.example".into()]).unwrap();
    let old = get("/.well-known/ic-domains");
    set_domains_now(vec!["new.example".into()]).unwrap();
    assert!(serve::certified_answer("/.well-known/ic-domains", &get("/.well-known/ic-domains")));
    assert!(!serve::certified_answer("/.well-known/ic-domains", &old));
}

/// A commit's file at a URL the host answers itself is no page of the
/// site: it is not served, and the tree holds no entry for it. Until
/// 2026-12 it had a leaf of its own at `/.well-known/ic-git-site` (and at
/// `/.well-known/ic-domains`), under the expression of the host's own
/// answer: the host never served it, but a replica that lies could, with
/// a witness of the certified root, and a verifier would read there that
/// the host serves another repo (an audit medium).
#[test]
fn a_commits_file_is_not_certified_at_the_hosts_own_urls() {
    fresh();
    let claim = br#"{"repo":"other","commit":"1111111111111111111111111111111111111111","git_canister":"rrkah-fqaaa-aaaaa-aaaaq-cai"}"#;
    let listed = b"app.victim.example\n";
    let files: Vec<(&str, &str, &[u8])> = vec![
        (".well-known/ic-git-site", ".well-known/ic-git-site", claim),
        (".well-known/ic-domains", ".well-known/ic-domains", listed),
        // A directory of the name, as the walk names its index.html, and
        // a file below one.
        (".well-known/ic-git-site/", ".well-known/ic-git-site/index.html", claim),
        (".well-known/ic-git-site/index.html", ".well-known/ic-git-site/index.html", claim),
        (".well-known/ic-domains/more", ".well-known/ic-domains/more", listed),
        // Names that only decode to one.
        (".well-known/ic-git%2Dsite", ".well-known/ic-git%2Dsite", claim),
    ];
    let mut pages = vec![page("", "index.html", b"<h1>site</h1>"), page(".well-known/other.txt", ".well-known/other.txt", b"the site's own")];
    pages.extend(files.iter().map(|(url, path, body)| page(url, path, body)));
    // The commit is taken: a repo that carries such a file still deploys.
    assert_eq!(release("a", pages.clone()), Ok(true));
    assert_eq!(status_now().pages, pages.len() as u32);

    // The host's own answers, and no other, at its two URLs.
    let own = get("/.well-known/ic-git-site");
    assert!(String::from_utf8_lossy(&own.body).contains("\"repo\":\"web\""));
    assert!(serve::certified("/.well-known/ic-git-site", "GET", None) && serve::certified_answer("/.well-known/ic-git-site", &own));
    assert_eq!(get("/.well-known/ic-domains").body, b"");
    for (url, _, body) in &files {
        // Asked for, each is the site's miss (or the host's own answer).
        let got = get(&format!("/{url}"));
        assert_ne!(got.body, body.to_vec(), "/{url}");
        assert!(header(&got, "X-Ic-Git-Path").is_none(), "/{url}");
    }
    assert_eq!(get("/.well-known/ic-git-site/").status_code, 404);
    assert_eq!(get("/.well-known/ic-git-site/index.html").status_code, 404);
    // A file beside them is a page as any other, and the check above
    // would have found an entry: this one's is there.
    let beside = get("/.well-known/other.txt");
    assert_eq!((beside.status_code, beside.body.as_slice()), (200, &b"the site's own"[..]));
    assert!(serve::certified("/.well-known/other.txt", "GET", None) && serve::certified_answer("/.well-known/other.txt", &beside));

    // The tree holds nothing for the files: it is the tree of the same
    // commit without them, to the root. (With one page more it is
    // another.)
    let with = serve::root_for_tests();
    assert_eq!(release("a", pages[..2].to_vec()), Ok(true));
    assert_eq!(serve::root_for_tests(), with, "the commit's files at the host's own URLs have entries");
    let mut more = pages[..2].to_vec();
    more.push(page("more.txt", "more.txt", b"more"));
    assert_eq!(release("a", more), Ok(true));
    assert_ne!(serve::root_for_tests(), with);
}

/// Every answer of a site host says `X-Content-Type-Options: nosniff`,
/// certified, with no `_headers` at all: its pages, its miss, its own
/// answers, and the 404 of no commit. Until 2026-12 a site that named no
/// headers was sent none (an audit medium).
#[test]
fn every_answer_says_nosniff_unless_the_site_says_otherwise() {
    fresh();
    let nosniff = |url: &str| {
        let res = get(url);
        assert_eq!(header(&res, "X-Content-Type-Options"), Some("nosniff"), "{url}");
        assert_eq!(res.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("X-Content-Type-Options")).count(), 1, "{url}");
        assert!(serve::certified(url, "GET", None), "{url}");
    };
    // No commit: the 404 everywhere, and the domains file.
    nosniff("/");
    nosniff("/.well-known/ic-domains");
    let big = vec![b'j'; CHUNK + 5];
    assert_eq!(release("a", vec![page("", "index.html", b"<h1>home</h1>"), page("app.js", "app.js", &big)]), Ok(true));
    for url in ["/", "/app.js", "/nope", "/.well-known/ic-git-site", "/.well-known/ic-domains"] {
        nosniff(url);
    }
    // A chunk past the first carries it too, certified for its Range.
    let range = format!("bytes={CHUNK}-");
    assert_eq!(header(&serve::http_request("/app.js", "GET", Some(&range)), "X-Content-Type-Options"), Some("nosniff"));
    assert!(serve::certified("/app.js", "GET", Some(&range)));
    // The header is in what the certificates cover: an answer without it
    // is not the one certified.
    let mut stripped = get("/.well-known/ic-git-site");
    assert!(serve::certified_answer("/.well-known/ic-git-site", &stripped));
    stripped.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("X-Content-Type-Options"));
    assert!(!serve::certified_answer("/.well-known/ic-git-site", &stripped));
}

/// A site's `_headers` sets its security headers, `Strict-Transport-
/// Security` among them, and replaces the default where it names it. The
/// fallback is one answer at every miss, so it carries the rules of
/// `/200.html` (`/*` among them) and not those of the path asked.
#[test]
fn a_sites_own_headers_replace_the_default_and_the_fallback_takes_its_own() {
    fresh();
    let rules = b"/*\n  Strict-Transport-Security: max-age=31536000\n  Content-Security-Policy: frame-ancestors 'self'\n/app/*\n  Referrer-Policy: no-referrer\n/legacy/*\n  X-Content-Type-Options: off\n";
    let pages = vec![
        page("", "index.html", b"<h1>home</h1>"),
        page("app/main.js", "app/main.js", b"1"),
        page("legacy/old.js", "legacy/old.js", b"2"),
        page("200.html", "200.html", b"<div id=app></div>"),
        page("_headers", "_headers", rules),
    ];
    assert_eq!(release("b", pages), Ok(true));
    let home = get("/");
    assert_eq!(header(&home, "Strict-Transport-Security"), Some("max-age=31536000"));
    assert_eq!(header(&home, "Content-Security-Policy"), Some("frame-ancestors 'self'"));
    assert_eq!(header(&home, "X-Content-Type-Options"), Some("nosniff"));
    assert_eq!(header(&get("/app/main.js"), "Referrer-Policy"), Some("no-referrer"));
    let old = get("/legacy/old.js");
    assert_eq!(old.headers.iter().filter(|(k, _)| k == "X-Content-Type-Options").map(|(_, v)| v.as_str()).collect::<Vec<_>>(), ["off"]);
    // A deep link under /app/ and one under /legacy/: the fallback, with
    // the rules of /200.html, which /* names and the two prefixes do not.
    for miss in ["/app/deep/link", "/legacy/gone"] {
        let res = get(miss);
        assert_eq!((res.status_code, header(&res, "X-Ic-Git-Path")), (200, Some("200.html")), "{miss}");
        assert_eq!(header(&res, "Strict-Transport-Security"), Some("max-age=31536000"), "{miss}");
        assert_eq!(header(&res, "Referrer-Policy"), None, "{miss}");
        assert_eq!(header(&res, "X-Content-Type-Options"), Some("nosniff"), "{miss}");
        assert!(serve::certified(miss, "GET", None), "{miss}");
    }
    // HSTS is in what the certificates cover.
    let mut stripped = get("/");
    assert!(serve::certified_answer("/", &stripped));
    stripped.headers.retain(|(k, _)| k != "Strict-Transport-Security");
    assert!(!serve::certified_answer("/", &stripped));
}

// The service as the endpoints above declare it, for the test below. In
// tests only: the built module exports no candid of its own, and is not
// changed by this.
candid::export_service!();

/// The methods the Rust exports and `site.did` leaves out on purpose, each
/// with its reason. None today: every method is in the file.
const HIDDEN: &[&str] = &[];

/// `site.did` is written by hand, and it is what dfx and tools/e2e-local.sh
/// encode with: it says what the Rust says, method for method and type for
/// type. Until 2026-12 nothing held the file to the Rust, so a type changed
/// in one and not in the other passed.
#[test]
fn the_did_is_the_service() {
    let drift = did_drift(include_str!("../site.did"), &__export_service(), HIDDEN);
    assert_eq!(drift, Vec::<String>::new(), "canisters/site/site.did is not what the Rust exports");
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
