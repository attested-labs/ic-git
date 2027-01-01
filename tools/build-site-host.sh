#!/usr/bin/env bash
# The site host module (canisters/site, docs/LARGE_SITES.md section 1),
# built and gzipped where the git canister's build takes it from
# (crates/git/build.rs): build it before the git canister, and after any
# change to canisters/site or crates/serve. The reproducible build
# (Dockerfile.build) runs this, and exports the file it writes as
# site_host.wasm.gz, the module every site host runs.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
cargo build --locked -q --release --target wasm32-unknown-unknown -p site_canister
mkdir -p target/site-host
gzip -9 -n -c target/wasm32-unknown-unknown/release/site_canister.wasm >target/site-host/site_host.wasm.gz
