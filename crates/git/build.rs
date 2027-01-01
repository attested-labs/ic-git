//! The site host module the git canister carries (src/site_hosts.rs,
//! docs/LARGE_SITES.md section 1): the gzipped wasm of canisters/site,
//! built before this crate (tools/build-site-host.sh), at
//! `IC_GIT_SITE_HOST_WASM` or `target/site-host/site_host.wasm.gz`. Its
//! bytes are taken as they are, so the module every site host runs is the
//! file the reproducible build exports and the `ic-git#site-host` record
//! names.
//!
//! A release build for the IC (wasm32, `--release`) without the file
//! fails: a git canister that carries no module cannot create a site
//! host, and its hash would name a release that has none. One that is
//! meant to carry none says so, `IC_GIT_SITE_HOST_WASM=none`. Other
//! builds (unit tests, checks) carry none when the file is missing:
//! `site_hosts::MODULE` is empty, and no site host can be created.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=IC_GIT_SITE_HOST_WASM");
    let named = std::env::var("IC_GIT_SITE_HOST_WASM").ok().filter(|p| !p.is_empty());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("site_host.wasm.gz");
    if named.as_deref() == Some("none") {
        std::fs::write(out, []).unwrap();
        return;
    }
    let path = match &named {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../target/site-host/site_host.wasm.gz"),
    };
    println!("cargo:rerun-if-changed={}", path.display());
    let bytes = std::fs::read(&path).unwrap_or_default();
    let release = std::env::var("TARGET").is_ok_and(|t| t.starts_with("wasm32")) && std::env::var("PROFILE").is_ok_and(|p| p == "release");
    if bytes.is_empty() && (release || named.is_some()) {
        panic!(
            "no site host module at {}: build it first (tools/build-site-host.sh), or set IC_GIT_SITE_HOST_WASM=none \
             for a build of the git canister that carries none",
            path.display()
        );
    }
    std::fs::write(out, bytes).unwrap();
}
