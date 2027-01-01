//! Read-only JSON API for the repo browser (`browser/index.html`).
//!
//!   GET /api/repos
//!   GET /api/<repo>/refs
//!   GET /api/<repo>/commits/<rev>?n=<count>     first-parent walk
//!   GET /api/<repo>/commit/<rev>
//!   GET /api/<repo>/tree/<rev>[/<path>]
//!   GET /api/<repo>/blob/<rev>/<path>
//!   GET /api/<repo>/diff/<rev>[?base=<rev>]     the files that changed
//!   GET /api/<repo>/compare/<rev>[?base=<rev>]  where two histories part
//!   GET /api/<repo>/pulls[?state=done][&from=<n>]  pull requests, newest first
//!   GET /api/<repo>/pull/<id>                   one pull request
//!
//! The git side's half; the authority's routes (a repo's info, votes,
//! proposals and deploys, accounts, pricing) are in api_authority.rs, which
//! the canister asks first.
//!
//! `<rev>` is HEAD, a 40-hex oid, a bare branch or tag name, or a full ref
//! name. Segments are split on `/` first and percent-decoded second, so a
//! branch named `feature/login` is addressed as `feature%2Flogin`.
//! Path components are percent-decoded the same way.
//!
//! Every response that resolved a commit carries `X-Ic-Git-Commit`, the same
//! binding `/site` responses carry, so the page can show exactly which commit
//! it is looking at. Blobs are served as `text/plain` with `nosniff` whatever
//! their extension: this is a data endpoint for a page that renders content
//! itself, never a place from which markup executes.
//!
//! `/diff` is the files that differ between two commits' trees (diff.rs):
//! from `base` to `<rev>`, where `base` is the commit's first parent
//! unless the query names another rev, and nothing at all for a commit
//! with no parent, whose every file is then added. It names the blobs on
//! each side and reads none: the page fetches the two with `/blob` at the
//! `base` and `commit` this answers with, by `old_path` (or `path`) and
//! `path`, and works out the lines itself. The files come in path order,
//! within `DIFF_LIMITS`; `truncated` says the list stops short. A name
//! that is not UTF-8 is given as `/tree` gives it, with the replacement
//! character, and cannot be fetched by it.
//!
//! `/compare` is `<rev>` (the head) against `base`, the repo's HEAD unless
//! the query names another rev (graph.rs): their merge base, how many
//! commits each has that the other has not (`ahead`, the head's;
//! `behind`, the base's), and the head's own, newest first, as `/commits`
//! gives a commit, at most `MAX_COMMITS` of them (`truncated` says there
//! are more). What the head changed is then `/diff/<head>?base=` the
//! merge base. Two histories that share nothing have a null merge base.
//! The walk loads at most `COMPARE_COMMITS` commits, both sides' and the
//! common ones it passes on its way; where that does not find where the
//! two part, the answer is 422. The commits listed are the newest
//! `MAX_COMMITS`: there is no asking for the ones after.
//!
//! `/pulls` is the repo's open pull requests (pulls.rs), or with
//! `state=done` the merged and closed ones it keeps: a page of at most
//! `pulls::LIST_PAGE` from position `from`, with `next` to ask for more.
//! `/pull/<id>` is one, with its branches' tips now, so the page asks
//! `/compare/<head_seen>?base=<base_tip>` for what it would merge, and
//! `head_in_base`, whether the base holds the head already (null where
//! the walk's bound did not answer). A principal is given as its text.

use crate::diff;
use crate::graph;
use crate::object;
use crate::pulls;
use crate::site;
use crate::store::{self, ObjectType, Oid};
use crate::httpjson::{decode, error, json, ApiPath};
use ic_dev_kit_rs::http::{self, HttpResponse};
use serde::Serialize;

const DEFAULT_COMMITS: usize = 30;
const MAX_COMMITS: usize = 200;
/// How many commits one `/compare` loads to find where two histories
/// part.
const COMPARE_COMMITS: usize = 2000;
/// How many changed files one `/diff` lists, and how many directories it
/// opens to find them.
const DIFF_LIMITS: diff::Limits = diff::Limits { changes: 1000, dirs: 4000 };

#[derive(Serialize)]
struct RepoInfo {
    name: String,
    head: String,
    site: bool,
}

#[derive(Serialize)]
struct RefInfo {
    name: String,
    oid: String,
}

#[derive(Serialize)]
struct Ident {
    name: String,
    email: String,
    time: u64,
    tz: String,
}

#[derive(Serialize)]
struct CommitInfo {
    oid: String,
    tree: String,
    parents: Vec<String>,
    author: Option<Ident>,
    committer: Option<Ident>,
    message: String,
}

#[derive(Serialize)]
struct Entry {
    name: String,
    mode: String,
    kind: &'static str,
    oid: String,
}

#[derive(Serialize)]
struct TreeInfo {
    commit: String,
    path: String,
    entries: Vec<Entry>,
}

#[derive(Serialize)]
struct CompareInfo {
    head: String,
    base: String,
    /// Null for two histories that share nothing.
    merge_base: Option<String>,
    ahead: usize,
    behind: usize,
    /// The head's own commits, newest first.
    commits: Vec<CommitInfo>,
    truncated: bool,
}

#[derive(Serialize)]
struct MergedInfo {
    /// The base's tip at the push that showed the merge.
    commit: String,
    /// The head's tip it holds.
    head: String,
    at_ns: u64,
}

#[derive(Serialize)]
struct ClosedInfo {
    by: String,
    at_ns: u64,
}

#[derive(Serialize)]
struct PullInfo {
    id: u64,
    head: String,
    base: String,
    title: String,
    description: String,
    author: String,
    opened_ns: u64,
    head_at_open: String,
    /// "open", "merged" or "closed".
    state: &'static str,
    merged: Option<MergedInfo>,
    closed: Option<ClosedInfo>,
    /// Null once the branch is deleted.
    head_tip: Option<String>,
    base_tip: Option<String>,
    head_seen: String,
    /// Null where not asked (a list, a finished request) or not found
    /// within the walk's bound.
    head_in_base: Option<bool>,
}

#[derive(Serialize)]
struct PullsInfo {
    pulls: Vec<PullInfo>,
    next: Option<u64>,
    total: u64,
}

#[derive(Serialize)]
struct DiffSide {
    oid: String,
    mode: String,
    kind: &'static str,
}

#[derive(Serialize)]
struct DiffFile {
    path: String,
    status: &'static str,
    /// Where a renamed file was.
    #[serde(skip_serializing_if = "Option::is_none")]
    old_path: Option<String>,
    old: Option<DiffSide>,
    new: Option<DiffSide>,
}

#[derive(Serialize)]
struct DiffInfo {
    commit: String,
    /// The commit compared against; null for a commit with no parent.
    base: Option<String>,
    files: Vec<DiffFile>,
    truncated: bool,
}

/// Answer a GET under `/api/` that the authority's half (api_authority.rs)
/// did not. `url` is the full request URL, for the query.
pub fn handle(req: &ApiPath, url: &str) -> HttpResponse {
    let query = http::extract_query_params(url);
    if req.rest == "repos" {
        return json(200, &repos(), None);
    }
    let Some((repo, what, arg, more)) = req.repo_route() else {
        return error(404, "not found");
    };
    let repo = match decode(repo) {
        Ok(r) => r,
        Err(e) => return error(400, &e),
    };
    if !store::repo_exists(&repo) {
        return error(404, "no such repo");
    }
    match (what, arg, more) {
        ("refs", None, None) => {
            let refs: Vec<RefInfo> = store::list_refs(&repo)
                .into_iter()
                .map(|(name, oid)| RefInfo {
                    name,
                    oid: store::oid_hex(&oid),
                })
                .collect();
            json(200, &refs, None)
        }
        ("commits", Some(rev), None) => {
            let n = query
                .get("n")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(DEFAULT_COMMITS)
                .clamp(1, MAX_COMMITS);
            with_rev(&repo, rev, |tip| {
                let mut out = Vec::new();
                let mut cur = Some(tip);
                while let (Some(oid), true) = (cur, out.len() < n) {
                    let info = commit_info(&oid)?;
                    cur = info.parents.first().and_then(|p| store::parse_oid(p).ok());
                    out.push(info);
                }
                Ok(json(200, &out, Some(&tip)))
            })
        }
        ("commit", Some(rev), None) => {
            with_rev(&repo, rev, |tip| Ok(json(200, &commit_info(&tip)?, Some(&tip))))
        }
        ("tree", Some(rev), sub) => {
            let sub = match decode(sub.unwrap_or("")) {
                Ok(s) => s,
                Err(e) => return error(400, &e),
            };
            with_rev(&repo, rev, |tip| {
                let (ty, content) = object::node_at_path(&tip, &sub)?;
                if ty != ObjectType::Tree {
                    return Err(format!("'{sub}' is not a directory"));
                }
                let mut entries: Vec<Entry> = object::tree_entries(&content)?
                    .into_iter()
                    .map(|e| Entry {
                        name: String::from_utf8_lossy(&e.name).into_owned(),
                        kind: kind_of(&e.mode),
                        mode: e.mode,
                        oid: store::oid_hex(&e.oid),
                    })
                    .collect();
                // Directories first, then by name -- what every browser shows.
                entries.sort_by(|a, b| {
                    (a.kind != "tree").cmp(&(b.kind != "tree")).then(a.name.cmp(&b.name))
                });
                Ok(json(
                    200,
                    &TreeInfo {
                        commit: store::oid_hex(&tip),
                        path: sub.trim_matches('/').to_string(),
                        entries,
                    },
                    Some(&tip),
                ))
            })
        }
        ("blob", Some(rev), Some(sub)) => {
            let sub = match decode(sub) {
                Ok(s) => s,
                Err(e) => return error(400, &e),
            };
            with_rev(&repo, rev, |tip| {
                // A file past the limit is refused by the size its
                // stored value states, not inflated to be measured.
                let Some(body) = object::blob_at_path_within(&tip, &sub, site::MAX_BODY)? else {
                    return Ok(error(413, "file exceeds the single-response limit"));
                };
                let mut res = crate::git_response(200, "text/plain; charset=utf-8", body);
                res.headers
                    .push(("X-Content-Type-Options".to_string(), "nosniff".to_string()));
                res.headers
                    .push(("X-Ic-Git-Commit".to_string(), store::oid_hex(&tip)));
                res.headers
                    .push(("X-Ic-Git-Path".to_string(), sub.trim_matches('/').to_string()));
                Ok(res)
            })
        }
        ("compare", Some(rev), None) => {
            let base = match base_param(&query) {
                Ok(b) => b.unwrap_or_else(|| "HEAD".to_string()),
                Err(res) => return res,
            };
            with_rev(&repo, rev, |head| {
                let base = resolve_rev(&repo, &base)?;
                // Both revs are there: what goes wrong from here, a commit
                // under them missing or unreadable, is not "not found".
                let c = match graph::compare(&base, &head, COMPARE_COMMITS) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Ok(error(422, "the two are too many commits apart to compare")),
                    Err(e) => return Ok(error(500, &e)),
                };
                let commits = match c.ahead.iter().take(MAX_COMMITS).map(commit_info).collect::<Result<Vec<_>, _>>() {
                    Ok(commits) => commits,
                    Err(e) => return Ok(error(500, &e)),
                };
                let info = CompareInfo {
                    head: store::oid_hex(&head),
                    base: store::oid_hex(&base),
                    merge_base: c.merge_base.as_ref().map(store::oid_hex),
                    ahead: c.ahead.len(),
                    behind: c.behind,
                    truncated: c.ahead.len() > commits.len(),
                    commits,
                };
                Ok(json(200, &info, Some(&head)))
            })
        }
        ("diff", Some(rev), None) => {
            let base = match base_param(&query) {
                Ok(b) => b,
                Err(res) => return res,
            };
            with_rev(&repo, rev, |tip| {
                let (tree, parents) = commit_tree(&tip)?;
                let base = match base {
                    Some(b) => Some(resolve_rev(&repo, &b)?),
                    None => parents.first().copied(),
                };
                let old = base.as_ref().map(|b| commit_tree(b).map(|(tree, _)| tree)).transpose()?;
                let d = diff::tree_diff(old.as_ref(), &tree, DIFF_LIMITS)?;
                let text = |p: &[u8]| String::from_utf8_lossy(p).into_owned();
                let side = |s: diff::Side| DiffSide { oid: store::oid_hex(&s.oid), kind: kind_of(&s.mode), mode: s.mode };
                let files = d
                    .changes
                    .into_iter()
                    .map(|c| DiffFile {
                        path: text(&c.path),
                        status: c.status.as_str(),
                        old_path: c.old_path.as_deref().map(text),
                        old: c.old.map(side),
                        new: c.new.map(side),
                    })
                    .collect();
                let info = DiffInfo { commit: store::oid_hex(&tip), base: base.as_ref().map(store::oid_hex), files, truncated: d.truncated };
                Ok(json(200, &info, Some(&tip)))
            })
        }
        ("pulls", None, None) => {
            let open = match query.get("state").map(String::as_str) {
                None | Some("open") => true,
                Some("done") => false,
                Some(_) => return error(400, "state is open or done"),
            };
            let from = match query.get("from").map(|f| f.parse::<u64>()) {
                None => 0,
                Some(Ok(from)) => from,
                Some(Err(_)) => return error(400, "from is a position, a number"),
            };
            let page = pulls::list(&repo, open, from, pulls::LIST_PAGE as u32);
            json(200, &PullsInfo { pulls: page.pulls.iter().map(pull_info).collect(), next: page.next, total: page.total }, None)
        }
        ("pull", Some(id), None) => match id.parse::<u64>().ok().and_then(|id| pulls::get(&repo, id)) {
            Some(v) => json(200, &pull_info(&v), None),
            None => error(404, "no such pull request"),
        },
        _ => error(404, "not found"),
    }
}

/// A pull request as the page reads it.
fn pull_info(v: &pulls::PullView) -> PullInfo {
    let p = &v.pull;
    let (state, merged, closed) = match &p.state {
        pulls::PullState::Open => ("open", None, None),
        pulls::PullState::Merged { commit, head, at_ns } => {
            ("merged", Some(MergedInfo { commit: commit.clone(), head: head.clone(), at_ns: *at_ns }), None)
        }
        pulls::PullState::Closed { by, at_ns, .. } => ("closed", None, Some(ClosedInfo { by: by.to_text(), at_ns: *at_ns })),
    };
    PullInfo {
        id: p.id,
        head: p.head.clone(),
        base: p.base.clone(),
        title: p.title.clone(),
        description: p.description.clone(),
        author: p.author.to_text(),
        opened_ns: p.opened_ns,
        head_at_open: p.head_at_open.clone(),
        state,
        merged,
        closed,
        head_tip: v.head_tip.clone(),
        base_tip: v.base_tip.clone(),
        head_seen: v.head_seen.clone(),
        head_in_base: v.head_in_base,
    }
}

/// The rev the query names as `base`, decoded; none for none named or an
/// empty one. A bad escape is a 400.
fn base_param(query: &std::collections::HashMap<String, String>) -> Result<Option<String>, HttpResponse> {
    match query.get("base").filter(|b| !b.is_empty()).map(|b| decode(b)) {
        Some(Ok(b)) => Ok(Some(b)),
        Some(Err(e)) => Err(error(400, &e)),
        None => Ok(None),
    }
}

/// A commit's tree and parents.
fn commit_tree(oid: &Oid) -> Result<(Oid, Vec<Oid>), String> {
    let (ty, content) = store::get_object_parsed(oid).ok_or("commit object missing")?;
    if ty != ObjectType::Commit {
        return Err(format!("{} is not a commit", store::oid_hex(oid)));
    }
    let refs = object::commit_refs(&content)?;
    Ok((refs.tree, refs.parents))
}

fn repos() -> Vec<RepoInfo> {
    store::list_repos()
        .into_iter()
        .map(|name| RepoInfo {
            head: store::head_target(&name).unwrap_or_default(),
            site: site::get_config(&name).is_some(),
            name,
        })
        .collect()
}

/// Resolve `rev`, then run `f`; a resolution failure is a 404 and an error
/// from `f` (a bad path, a missing object) is also a 404 with its message.
fn with_rev(
    repo: &str,
    rev: &str,
    f: impl FnOnce(Oid) -> Result<HttpResponse, String>,
) -> HttpResponse {
    let rev = match decode(rev) {
        Ok(r) => r,
        Err(e) => return error(400, &e),
    };
    match resolve_rev(repo, &rev).and_then(f) {
        Ok(res) => res,
        Err(e) => error(404, &e),
    }
}

fn resolve_rev(repo: &str, rev: &str) -> Result<Oid, String> {
    let oid = if rev == "HEAD" {
        let branch = store::head_target(repo).ok_or("no such repo")?;
        store::get_ref(repo, &branch).ok_or("HEAD points at an unborn branch")?
    } else if let (40, Ok(oid)) = (rev.len(), store::parse_oid(rev)) {
        if !store::has_object(&oid) {
            return Err(format!("no such object: {rev}"));
        }
        oid
    } else {
        [
            rev.to_string(),
            format!("refs/heads/{rev}"),
            format!("refs/tags/{rev}"),
        ]
        .iter()
        .find_map(|name| store::get_ref(repo, name))
        .ok_or_else(|| format!("no such ref: {rev}"))?
    };
    peel(oid)
}

/// Follow annotated tags to the commit they name. A tag's target is
/// read off its first line (`StoredObject::tag_target`); what is not a
/// tag is known by the type its stored value states, and is not
/// inflated: a rev may name any object in the store by its id, a blob of
/// the most an object may be included. A tag stored before 2026-12 that
/// names no object on its first line peels to nothing, and is refused.
fn peel(mut oid: Oid) -> Result<Oid, String> {
    for _ in 0..8 {
        let stored = store::get_object_stored(&oid).ok_or("object missing")?;
        match stored.object_type {
            ObjectType::Tag => oid = stored.tag_target().ok_or_else(|| format!("the tag {} names no object on its first line", store::oid_hex(&oid)))?,
            ObjectType::Commit => return Ok(oid),
            ty => return Err(format!("{} is a {}, not a commit", store::oid_hex(&oid), ty.as_str())),
        }
    }
    Err("tag chain too deep".into())
}

fn commit_info(oid: &Oid) -> Result<CommitInfo, String> {
    let (ty, content) = store::get_object_parsed(oid).ok_or("commit object missing")?;
    if ty != ObjectType::Commit {
        return Err(format!("{} is not a commit", store::oid_hex(oid)));
    }
    let refs = object::commit_refs(&content)?;
    let meta = object::commit_meta(&content);
    Ok(CommitInfo {
        oid: store::oid_hex(oid),
        tree: store::oid_hex(&refs.tree),
        parents: refs.parents.iter().map(store::oid_hex).collect(),
        author: meta.author.as_deref().and_then(ident),
        committer: meta.committer.as_deref().and_then(ident),
        message: meta.message,
    })
}

/// "Name <email> 1234567890 +0000" -> Ident. Tolerates a missing timezone or
/// timestamp (hand-made objects) by leaving them empty/zero.
fn ident(s: &str) -> Option<Ident> {
    let (name, rest) = s.split_once('<')?;
    let (email, rest) = rest.split_once('>')?;
    let mut it = rest.split_whitespace();
    let time = object::ident_time(s).unwrap_or(0);
    let tz = it.nth(1).unwrap_or("").to_string();
    Some(Ident {
        name: name.trim().to_string(),
        email: email.to_string(),
        time,
        tz,
    })
}

fn kind_of(mode: &str) -> &'static str {
    match mode {
        m if object::is_tree_mode(m) => "tree",
        "160000" => "commit",
        "120000" => "symlink",
        _ => "blob",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_compare_is_against_head_or_the_base_named() {
        let (c1, c2) = seed("api-compare");
        // A branch off c1, one commit of its own: HEAD (c2) is the base.
        let t = store::put_object(ObjectType::Tree, b"");
        let side = store::put_object(
            ObjectType::Commit,
            format!("tree {}\nparent {}\nauthor Ann <ann@x> 1700000005 +0000\ncommitter Ann <ann@x> 1700000005 +0000\n\nside\n", store::oid_hex(&t), store::oid_hex(&c1)).as_bytes(),
        );
        store::set_ref("api-compare", "refs/heads/feature/side", side).unwrap();
        let res = get("/api/api-compare/compare/feature%2Fside");
        assert_eq!(res.status_code, 200);
        assert_eq!(header(&res, "X-Ic-Git-Commit"), Some(store::oid_hex(&side).as_str()));
        let v = body_json(&res);
        assert_eq!(v["head"], store::oid_hex(&side));
        assert_eq!(v["base"], store::oid_hex(&c2));
        assert_eq!(v["merge_base"], store::oid_hex(&c1));
        assert_eq!((v["ahead"].as_u64(), v["behind"].as_u64()), (Some(1), Some(1)));
        assert_eq!(v["truncated"], false);
        assert_eq!(v["commits"].as_array().unwrap().len(), 1);
        assert_eq!(v["commits"][0]["oid"], store::oid_hex(&side));
        assert_eq!(v["commits"][0]["message"], "side\n");
        // What the branch changed is its diff against the merge base.
        let d = body_json(&get(&format!("/api/api-compare/diff/feature%2Fside?base={}", v["merge_base"].as_str().unwrap())));
        assert_eq!(d["files"][0]["path"], "a.txt");
        assert_eq!(d["files"][0]["status"], "deleted");
        // A base named; the head contained in it: nothing ahead.
        let v = body_json(&get("/api/api-compare/compare/v1?base=feature%2Fside"));
        assert_eq!(v["merge_base"], store::oid_hex(&c1));
        assert_eq!((v["ahead"].as_u64(), v["behind"].as_u64()), (Some(0), Some(1)));
        assert_eq!(v["commits"].as_array().unwrap().len(), 0);
        // An empty base is none named.
        assert_eq!(body_json(&get("/api/api-compare/compare/v1?base="))["base"], store::oid_hex(&c2));
        for (url, status) in [
            ("/api/api-compare/compare/nope", 404),
            ("/api/api-compare/compare/HEAD?base=nope", 404),
            ("/api/api-compare/compare/HEAD?base=%zz", 400),
            ("/api/api-compare/compare", 404),
        ] {
            assert_eq!(get(url).status_code, status, "{url}");
        }
    }

    /// A commit of old history whose tree names a file twice (stored
    /// before 2026-12) is listed, read and compared by no reading of the
    /// tree at all: the listing, a file under it and the diff each
    /// refuse, saying what the tree is. Until then the listing showed
    /// both entries, a path read the first and the diff the last.
    #[test]
    fn a_tree_that_is_not_in_gits_form_is_listed_read_and_compared_by_none() {
        store::create_repo("api-form").unwrap();
        let (one, two) = (store::put_object(ObjectType::Blob, b"one\n"), store::put_object(ObjectType::Blob, b"two\n"));
        let entry = |oid: &Oid| [&b"100644 page\0"[..], oid.as_slice()].concat();
        let fine = store::put_object(ObjectType::Tree, &entry(&one));
        let twice = store::put_object(ObjectType::Tree, &[entry(&two), entry(&one)].concat());
        let c1 = store::put_object(ObjectType::Commit, format!("tree {}\nauthor Ann <ann@x> 1700000000 +0000\ncommitter Ann <ann@x> 1700000000 +0000\n\none\n", store::oid_hex(&fine)).as_bytes());
        let c2 = store::put_object(ObjectType::Commit, format!("tree {}\nparent {}\nauthor Ann <ann@x> 1700000001 +0000\ncommitter Ann <ann@x> 1700000001 +0000\n\ntwo\n", store::oid_hex(&twice), store::oid_hex(&c1)).as_bytes());
        store::set_ref("api-form", &store::head_target("api-form").unwrap(), c2).unwrap();
        for url in ["/api/api-form/tree/HEAD", "/api/api-form/blob/HEAD/page", "/api/api-form/diff/HEAD"] {
            let res = get(url);
            assert_ne!(res.status_code, 200, "{url}");
            assert!(String::from_utf8_lossy(&res.body).contains("a tree is not in git's form: it names 'page' twice"), "{url}: {}", String::from_utf8_lossy(&res.body));
        }
        // The commit is still there to read, and the one before it whole.
        assert_eq!(get("/api/api-form/commit/HEAD").status_code, 200);
        assert_eq!(get(&format!("/api/api-form/tree/{}", store::oid_hex(&c1))).status_code, 200);
    }

    #[test]
    fn a_diff_is_against_the_first_parent_or_the_base_named() {
        let (c1, c2) = seed("api-diff");
        // c2 added "sub dir"/b.txt over its parent c1.
        let res = get("/api/api-diff/diff/HEAD");
        assert_eq!(res.status_code, 200);
        assert_eq!(header(&res, "X-Ic-Git-Commit"), Some(store::oid_hex(&c2).as_str()));
        let v = body_json(&res);
        assert_eq!(v["commit"], store::oid_hex(&c2));
        assert_eq!(v["base"], store::oid_hex(&c1));
        assert_eq!(v["truncated"], false);
        let files = v["files"].as_array().unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["path"], "sub dir/b.txt");
        assert_eq!(files[0]["status"], "added");
        assert!(files[0]["old"].is_null());
        assert!(files[0].get("old_path").is_none());
        assert_eq!(files[0]["new"]["mode"], "100644");
        assert_eq!(files[0]["new"]["kind"], "blob");
        // The blob it names is the one /blob serves at the commit and path.
        let b = store::put_object(ObjectType::Blob, b"bravo\n");
        assert_eq!(files[0]["new"]["oid"], store::oid_hex(&b));
        // A commit with no parent: nothing to compare against, all added.
        let root = body_json(&get("/api/api-diff/diff/v1"));
        assert!(root["base"].is_null());
        assert_eq!(root["files"][0]["path"], "a.txt");
        assert_eq!(root["files"][0]["status"], "added");
        // A base named in the query, here the other way round: deleted.
        let back = body_json(&get("/api/api-diff/diff/v1?base=HEAD"));
        assert_eq!(back["commit"], store::oid_hex(&c1));
        assert_eq!(back["base"], store::oid_hex(&c2));
        assert_eq!(back["files"][0]["status"], "deleted");
        assert!(back["files"][0]["new"].is_null());
        // An empty base is none named: the first parent.
        assert_eq!(body_json(&get("/api/api-diff/diff/HEAD?base="))["base"], store::oid_hex(&c1));
        // A commit against itself: nothing.
        let same = body_json(&get(&format!("/api/api-diff/diff/HEAD?base={}", store::oid_hex(&c2))));
        assert_eq!(same["files"].as_array().unwrap().len(), 0);
        // A branch with a slash in its name, as base, percent-encoded.
        store::set_ref("api-diff", "refs/heads/feature/login", c1).unwrap();
        let named = body_json(&get("/api/api-diff/diff/HEAD?base=feature%2Flogin"));
        assert_eq!(named["base"], store::oid_hex(&c1));
        for (url, status) in [
            ("/api/api-diff/diff/nope", 404),
            ("/api/api-diff/diff/HEAD?base=nope", 404),
            ("/api/api-diff/diff/HEAD?base=%zz", 400),
            ("/api/api-diff/diff/HEAD/extra", 404),
            ("/api/api-diff/diff", 404),
        ] {
            assert_eq!(get(url).status_code, status, "{url}");
        }
    }

    #[test]
    fn pull_requests_are_listed_and_read() {
        let (c1, c2) = seed("api-pulls");
        let side = store::commit_file_for_tests("api-pulls", "side.txt", b"side", Some(c1));
        store::set_ref("api-pulls", "refs/heads/main", c2).unwrap();
        store::set_ref("api-pulls", "refs/heads/feature/side", side).unwrap();
        let who = candid::Principal::from_slice(&[7; 29]);
        let id = pulls::open("api-pulls", who, "feature/side", "main", "Add <b>side</b>", "why\nand how", 5).unwrap();
        let v = body_json(&get("/api/api-pulls/pulls"));
        assert_eq!((v["total"].as_u64(), v["next"].is_null()), (Some(1), true));
        let p = &v["pulls"][0];
        assert_eq!((p["id"].as_u64(), p["state"].as_str()), (Some(id), Some("open")));
        assert_eq!(p["title"], "Add <b>side</b>", "as stored: the page escapes it");
        assert_eq!((p["head"].as_str(), p["base"].as_str()), (Some("feature/side"), Some("main")));
        assert_eq!(p["author"], who.to_text());
        assert_eq!(p["head_tip"], store::oid_hex(&side));
        assert_eq!(p["base_tip"], store::oid_hex(&c2));
        assert!(p["head_in_base"].is_null(), "a list walks nothing");
        let one = body_json(&get(&format!("/api/api-pulls/pull/{id}")));
        assert_eq!(one["head_in_base"], false);
        assert_eq!(one["description"], "why\nand how");
        // What it would merge is the compare the page already draws.
        let cmp = body_json(&get(&format!("/api/api-pulls/compare/{}?base={}", one["head_seen"].as_str().unwrap(), one["base_tip"].as_str().unwrap())));
        assert_eq!(cmp["ahead"], 1);
        assert_eq!(body_json(&get("/api/api-pulls/pulls?state=done"))["total"], 0);
        pulls::close("api-pulls", id, who, 9).unwrap();
        let done = body_json(&get("/api/api-pulls/pulls?state=done"));
        assert_eq!(done["pulls"][0]["state"], "closed");
        assert_eq!(done["pulls"][0]["closed"]["by"], who.to_text());
        assert_eq!(body_json(&get("/api/api-pulls/pulls?state=open"))["total"], 0);
        for (url, status) in [
            ("/api/api-pulls/pull/99", 404),
            ("/api/api-pulls/pull/x", 404),
            ("/api/api-pulls/pull", 404),
            ("/api/api-pulls/pulls/1", 404),
            ("/api/api-pulls/pulls?state=all", 400),
            ("/api/api-pulls/pulls?from=x", 400),
            ("/api/nope/pulls", 404),
        ] {
            assert_eq!(get(url).status_code, status, "{url}");
        }
    }

    /// The git side's half of /api, as the canister asks it once the
    /// authority's half has passed.
    fn get(url: &str) -> HttpResponse {
        let path = http::extract_path(url);
        match ApiPath::parse(path) {
            Some(req) => handle(&req, url),
            None => error(404, "not found"),
        }
    }

    fn body_json(res: &HttpResponse) -> serde_json::Value {
        serde_json::from_slice(&res.body).unwrap()
    }

    fn header<'a>(res: &'a HttpResponse, k: &str) -> Option<&'a str> {
        res.headers.iter().find(|(h, _)| h == k).map(|(_, v)| v.as_str())
    }

    /// Two commits: c1 (a.txt) -> c2 (a.txt, "sub dir"/b.txt), a tag ref on c1.
    fn seed(repo: &str) -> (Oid, Oid) {
        store::create_repo(repo).unwrap();
        let a = store::put_object(ObjectType::Blob, b"alpha\n");
        let b = store::put_object(ObjectType::Blob, b"bravo\n");
        let mut t1 = Vec::new();
        t1.extend_from_slice(b"100644 a.txt\0");
        t1.extend_from_slice(a.as_slice());
        let t1 = store::put_object(ObjectType::Tree, &t1);
        let c1 = store::put_object(
            ObjectType::Commit,
            format!(
                "tree {}\nauthor Ann <ann@x> 1700000000 +0100\ncommitter Bob <bob@x> 1700000001 +0000\n\nfirst\n\nbody line\n",
                store::oid_hex(&t1)
            )
            .as_bytes(),
        );
        let mut sub = Vec::new();
        sub.extend_from_slice(b"100644 b.txt\0");
        sub.extend_from_slice(b.as_slice());
        let sub = store::put_object(ObjectType::Tree, &sub);
        let mut t2 = Vec::new();
        t2.extend_from_slice(b"100644 a.txt\0");
        t2.extend_from_slice(a.as_slice());
        t2.extend_from_slice(b"40000 sub dir\0");
        t2.extend_from_slice(sub.as_slice());
        let t2 = store::put_object(ObjectType::Tree, &t2);
        let c2 = store::put_object(
            ObjectType::Commit,
            format!(
                "tree {}\nparent {}\nauthor Ann <ann@x> 1700000002 +0100\ncommitter Ann <ann@x> 1700000002 +0100\n\nsecond\n",
                store::oid_hex(&t2),
                store::oid_hex(&c1)
            )
            .as_bytes(),
        );
        let branch = store::head_target(repo).unwrap();
        store::set_ref(repo, &branch, c2).unwrap();
        store::set_ref(repo, "refs/tags/v1", c1).unwrap();
        (c1, c2)
    }

    #[test]
    fn lists_repos_and_refs() {
        seed("api-list");
        let res = get("/api/repos");
        assert_eq!(res.status_code, 200);
        let v = body_json(&res);
        let me = v
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "api-list")
            .expect("repo listed");
        assert_eq!(me["head"], "refs/heads/main");
        assert_eq!(me["site"], false);

        let refs = body_json(&get("/api/api-list/refs"));
        let names: Vec<&str> = refs.as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"refs/heads/main"));
        assert!(names.contains(&"refs/tags/v1"));
    }

    #[test]
    fn walks_commits_first_parent_with_limit() {
        let (c1, c2) = seed("api-log");
        let res = get("/api/api-log/commits/HEAD");
        assert_eq!(res.status_code, 200);
        assert_eq!(header(&res, "X-Ic-Git-Commit"), Some(store::oid_hex(&c2).as_str()));
        let v = body_json(&res);
        let arr = v.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["oid"], store::oid_hex(&c2));
        assert_eq!(arr[1]["oid"], store::oid_hex(&c1));
        assert_eq!(arr[0]["message"], "second\n");
        assert_eq!(arr[1]["author"]["name"], "Ann");
        assert_eq!(arr[1]["author"]["email"], "ann@x");
        assert_eq!(arr[1]["author"]["time"], 1700000000u64);
        assert_eq!(arr[1]["author"]["tz"], "+0100");
        assert_eq!(arr[1]["committer"]["name"], "Bob");
        assert_eq!(arr[1]["message"], "first\n\nbody line\n");

        let one = body_json(&get("/api/api-log/commits/main?n=1"));
        assert_eq!(one.as_array().unwrap().len(), 1);
        // A tag name and a raw oid both resolve.
        let tagged = body_json(&get("/api/api-log/commit/v1"));
        assert_eq!(tagged["oid"], store::oid_hex(&c1));
        let by_oid = body_json(&get(&format!("/api/api-log/commit/{}", store::oid_hex(&c1))));
        assert_eq!(by_oid["parents"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn lists_trees_and_serves_blobs() {
        let (_, c2) = seed("api-tree");
        let root = body_json(&get("/api/api-tree/tree/HEAD"));
        assert_eq!(root["commit"], store::oid_hex(&c2));
        assert_eq!(root["path"], "");
        let entries = root["entries"].as_array().unwrap();
        // Directory sorts first.
        assert_eq!(entries[0]["name"], "sub dir");
        assert_eq!(entries[0]["kind"], "tree");
        assert_eq!(entries[1]["name"], "a.txt");
        assert_eq!(entries[1]["kind"], "blob");
        assert_eq!(entries[1]["mode"], "100644");

        // Percent-decoded path, trailing slash tolerated.
        let sub = body_json(&get("/api/api-tree/tree/HEAD/sub%20dir/"));
        assert_eq!(sub["path"], "sub dir");
        assert_eq!(sub["entries"][0]["name"], "b.txt");

        let blob = get("/api/api-tree/blob/HEAD/sub%20dir/b.txt");
        assert_eq!(blob.status_code, 200);
        assert_eq!(blob.body, b"bravo\n");
        assert_eq!(header(&blob, "Content-Type"), Some("text/plain; charset=utf-8"));
        assert_eq!(header(&blob, "X-Content-Type-Options"), Some("nosniff"));
        assert_eq!(header(&blob, "X-Ic-Git-Path"), Some("sub dir/b.txt"));
        assert_eq!(header(&blob, "X-Ic-Git-Commit"), Some(store::oid_hex(&c2).as_str()));

        // A slash in a branch name travels percent-encoded as one segment.
        store::set_ref("api-tree", "refs/heads/feature/login", c2).unwrap();
        let slashy = get("/api/api-tree/tree/feature%2Flogin/sub%20dir");
        assert_eq!(slashy.status_code, 200, "{}", String::from_utf8_lossy(&slashy.body));
        assert_eq!(body_json(&slashy)["path"], "sub dir");
        assert_eq!(get("/api/api-tree/commit/feature%2Flogin").status_code, 200);

        // Old commit sees the old tree.
        let old = body_json(&get("/api/api-tree/tree/v1"));
        assert_eq!(old["entries"].as_array().unwrap().len(), 1);
    }

    /// What a rev or a path names is told from a tag or a file of a size
    /// to answer with by its stored value's type and size, with nothing
    /// inflated: values here whose streams do not inflate at all are
    /// answered for, where a read of their content would trap.
    #[test]
    fn a_type_or_a_size_is_read_with_nothing_inflated() {
        let (c1, _) = seed("uninflated");
        let as_stored = |object_type: ObjectType, len: u32| {
            let mut value = vec![object_type as u8];
            value.extend_from_slice(&len.to_le_bytes());
            value.extend_from_slice(b"no stream");
            value
        };
        let blob = store::oid_of(ObjectType::Blob, b"a blob no read inflates");
        store::put_stored(blob, as_stored(ObjectType::Blob, 10));
        let commit = store::oid_of(ObjectType::Commit, b"a commit no read inflates");
        store::put_stored(commit, as_stored(ObjectType::Commit, 10));
        assert_eq!(peel(commit), Ok(commit));
        assert_eq!(peel(blob), Err(format!("{} is a blob, not a commit", store::oid_hex(&blob))));
        let res = get(&format!("/api/uninflated/commit/{}", store::oid_hex(&blob)));
        assert_eq!(res.status_code, 404);
        // Tags are followed as before, to a commit or to what is none.
        let tag = |target: &Oid| store::put_object(ObjectType::Tag, format!("object {}\ntype commit\ntag t\n\nm\n", store::oid_hex(target)).as_bytes());
        assert_eq!(peel(tag(&tag(&c1))), Ok(c1));
        assert!(peel(tag(&blob)).unwrap_err().contains("is a blob"));
        // A tag stored before a push's tags were held to git's form,
        // its object named after its type: it names none, and peels to
        // nothing, as every reader of it finds.
        let old = store::put_object(ObjectType::Tag, format!("type commit\nobject {}\ntag t\n\nm\n", store::oid_hex(&c1)).as_bytes());
        assert_eq!(peel(old), Err(format!("the tag {} names no object on its first line", store::oid_hex(&old))));
        assert_eq!(get(&format!("/api/uninflated/commit/{}", store::oid_hex(&old))).status_code, 404);

        // A file past the single-response limit, by its stated size.
        let large = store::oid_of(ObjectType::Blob, b"a large file no read inflates");
        store::put_stored(large, as_stored(ObjectType::Blob, site::MAX_BODY as u32 + 1));
        let mut tree = Vec::new();
        tree.extend_from_slice(b"100644 large.bin\0");
        tree.extend_from_slice(large.as_slice());
        let tree = store::put_object(ObjectType::Tree, &tree);
        let tip = store::put_object(ObjectType::Commit, format!("tree {}\n\nlarge\n", store::oid_hex(&tree)).as_bytes());
        let res = get(&format!("/api/uninflated/blob/{}/large.bin", store::oid_hex(&tip)));
        assert_eq!(res.status_code, 413);
    }

    #[test]
    fn errors_are_json_404s() {
        seed("api-err");
        for (url, status) in [
            ("/api/nope/refs", 404),
            ("/api/api-err/tree/nope", 404),
            ("/api/api-err/tree/HEAD/missing", 404),
            ("/api/api-err/tree/HEAD/a.txt", 404),
            ("/api/api-err/blob/HEAD/sub%20dir", 404),
            ("/api/api-err/blob/HEAD", 404),
            ("/api/api-err/whatever", 404),
            ("/api/api-err/blob/HEAD/%zz", 400),
            ("/api/", 404),
        ] {
            let res = get(url);
            assert_eq!(res.status_code, status, "{url}");
            assert_eq!(header(&res, "Content-Type"), Some("application/json"), "{url}");
            assert!(body_json(&res)["error"].is_string(), "{url}");
        }
    }
}
