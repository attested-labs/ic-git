//! Test fixtures for the canister crate's tests, which run both sides
//! together: a seeded repo, and /api as the canister answers it.

use crate::store::{self, ObjectType, Oid};
use ic_dev_kit_rs::http::HttpResponse;

/// Both sides installed into each other, as init does. Every test that
/// reaches across the cut starts here.
pub fn sides() {
    static GIT: ic_git_git::for_authority::Git = ic_git_git::for_authority::Git { is_operator: crate::is_operator };
    ic_git_authority::to_git::install(&GIT);
    ic_git_git::to_authority::install(&ic_git_authority::for_git::Authority);
}

/// The flows that await the other side, driven to completion: in one
/// canister every answer is ready at once.
pub fn run<F: std::future::Future>(f: F) -> F::Output {
    futures::executor::block_on(f)
}

/// All of /api: the authority's answers, and this canister's for the rest.
pub fn get(url: &str) -> HttpResponse {
    let path = ic_dev_kit_rs::http::extract_path(url);
    match ic_git_common::httpjson::ApiPath::parse(path) {
        Some(req) => ic_git_authority::api_authority::handle(&req).unwrap_or_else(|| ic_git_git::api::handle(&req, url)),
        None => ic_git_common::httpjson::error(404, "not found"),
    }
}

pub fn body_json(res: &HttpResponse) -> serde_json::Value {
    serde_json::from_slice(&res.body).unwrap()
}

/// Two commits: c1 (a.txt) -> c2 (a.txt, "sub dir"/b.txt), a tag ref on c1.
/// The repo is ownerless, as one created before tenancy.
pub fn seed(repo: &str) -> (Oid, Oid) {
    sides();
    ic_git_authority::tenancy::test_repo(repo);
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
