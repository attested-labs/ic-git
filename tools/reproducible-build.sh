#!/usr/bin/env bash
# Reproducible build of the ic-git canister, and (optionally) proof that the
# deployed canister runs exactly this source. (R1: verifiable backend.)
# See REPRODUCIBLE_BUILD.md.
#
#   tools/reproducible-build.sh            build natively (host dfx), print sha256
#   tools/reproducible-build.sh --docker   build in the pinned container (portable);
#                                          exports the authority and git canister modules
#                                          to target/reproducible/<name>-<commit>.wasm.gz
#   tools/reproducible-build.sh --check    also diff the authority and git canister
#                                          modules vs the hashes the IC reports for
#                                          umobs and 34koz
#   tools/reproducible-build.sh --allow-dirty  build a tree with uncommitted edits
#
# The IC module hash is the sha256 of the deployed wasm module, so a matching
# sha256 here means the running code is byte-identical to this tree -- verified
# from the IC's own certified state, without trusting the deployer.
#
# For a real third-party verification use --docker (fixes the toolchain, dfx
# version, platform, and every path baked into the wasm); the native path is a
# convenience that is only meaningful when the host already matches
# rust-toolchain.toml + dfx 0.31.0. Either way, build through this script: it
# applies the --remap-path-prefix mapping that makes the hash machine-
# independent, which a bare `dfx build` does not.
#
# Exit codes: 0 both match (or no --check), 1 either mismatches, 2 usage, 3 could not read
# the on-chain hash (which is NOT a mismatch and must not be reported as one).
set -euo pipefail
cd "$(dirname "$0")/.."

# Since the cut (docs/CANISTER_SPLIT.md, step 16, 2026-11-16) umobs runs the
# authority module and 34koz the git canister module. A commit from before
# 2026-12 also builds both sides as one module, which ran on umobs until the
# cut: its hash is printed when the recipe built it, for older records.
AUTHORITY=umobs-yiaaa-aaaab-agyrq-cai
GIT=34koz-jyaaa-aaaab-ahejq-cai
cleanup_paths=()
cleanup() { [ ${#cleanup_paths[@]} -eq 0 ] || rm -rf "${cleanup_paths[@]}"; }
trap cleanup EXIT

use_docker=0
do_check=0
allow_dirty=0
for arg in "$@"; do
  case "$arg" in
    --docker) use_docker=1 ;;
    --check)  do_check=1 ;;
    --allow-dirty) allow_dirty=1 ;;
    -h|--help) sed -n '2,28p' "$0"; exit 0 ;;
    *) echo "unknown arg: $arg" >&2; exit 2 ;;
  esac
done

# Which tree is being built. An attestation names a commit, so a hash produced
# from a working tree with local edits must never be presented as that commit's
# hash: the container build copies the working tree and .git is excluded from
# the build context, so nothing downstream can detect the difference.
commit=unknown
if git rev-parse --git-dir >/dev/null 2>&1; then
  commit=$(git rev-parse HEAD)
  if [ -n "$(git status --porcelain)" ]; then
    if [ "$allow_dirty" = 1 ]; then
      commit="$commit-dirty"
      echo "WARNING: building a dirty tree; the resulting hash belongs to no commit." >&2
    else
      echo "refusing to build: the working tree has uncommitted changes." >&2
      echo "Reproduce from a clean checkout of the attested commit, or pass" >&2
      echo "--allow-dirty for a local experiment (never for an attestation)." >&2
      exit 2
    fi
  fi
fi
echo "source commit       : $commit"

# Copy /build/$4 out of a built image to $2 and check that its sha256 is $3
# -- the hash the container itself reported.
export_wasm() {
  local image=$1 dest=$2 want=$3 name=$4 id
  mkdir -p "$(dirname "$dest")"
  id=$(docker create "$image")
  docker cp "$id:/build/$name" "$dest"
  docker rm "$id" >/dev/null
  local got
  got=$(shasum -a 256 "$dest" | awk '{print $1}')
  if [ "$got" != "$want" ]; then
    echo "exported artifact hash $got != container-reported $want" >&2
    exit 1
  fi
}

if [ "$use_docker" = 1 ]; then
  command -v docker >/dev/null || { echo "docker not found" >&2; exit 1; }
  # Build the COMMIT, not the directory. `git archive` gives docker a context
  # containing exactly the tracked files at $commit, so uncommitted edits are
  # absent by construction rather than merely refused above, and SOURCE_COMMIT
  # describes what was actually fed in instead of asserting it. --allow-dirty
  # falls back to the working tree, which is why that mode must never back an
  # attestation.
  if [ "$allow_dirty" = 1 ] || [ "$commit" = unknown ]; then
    ctx=.
  else
    ctx=$(mktemp -d)
    cleanup_paths+=("$ctx")
    git archive --format=tar "$commit" | tar -x -C "$ctx"
  fi
  # Take the Dockerfile from the context too, so the recipe and the sources it
  # builds come from the same commit rather than from the working tree.
  # Pull the base image explicitly so its resolved digest is readable
  # afterwards: a BuildKit-driven build (the default on CI runners) keeps
  # what it pulls out of the image store, and `docker image inspect` would
  # find nothing to report.
  base_image=$(sed -n 's/^ARG BASE_IMAGE=//p' "$ctx/Dockerfile.build" | head -1)
  docker pull --platform=linux/amd64 -q "$base_image" >/dev/null
  docker build -f "$ctx/Dockerfile.build" --build-arg SOURCE_COMMIT="$commit" \
    -t ic-git-build "$ctx"
  # The container prints two hashes for each module: the raw wasm and its
  # gzip. The gzip is what gets installed (Dockerfile.build explains why),
  # so it is the hash the chain reports; the raw hash is kept for readers.
  hashes=$(docker run --rm ic-git-build 2>/dev/null)
  # An older recipe's one module of both sides, when it built one.
  built_wasm=$(echo "$hashes" | awk '$2=="combined_canister.wasm"{print $1}')
  built=$(echo "$hashes" | awk '$2=="combined_canister.wasm.gz"{print $1}')
  [ -n "$built" ] || built=$built_wasm   # recipes before the gzip step
  # Export the artifacts: what gets INSTALLED must be the container's output,
  # not a native rebuild, or the on-chain hash is not the reproducible one.
  if [ -n "$built_wasm" ]; then
    out="target/reproducible/combined_canister-${commit:0:7}.wasm"
    export_wasm ic-git-build "$out" "$built_wasm" combined_canister.wasm
    if [ "$built" != "$built_wasm" ]; then
      export_wasm ic-git-build "$out.gz" "$built" combined_canister.wasm.gz
    fi
  fi
  # The two modules (docs/CANISTER_SPLIT.md): the authority, umobs', and the
  # git canister. Recipes before step 12d have neither.
  for split in authority_canister git_canister; do
    split_wasm=$(echo "$hashes" | awk -v n="$split.wasm" '$2==n{print $1}')
    split_gz=$(echo "$hashes" | awk -v n="$split.wasm.gz" '$2==n{print $1}')
    [ -n "$split_gz" ] || continue
    split_out="target/reproducible/$split-${commit:0:7}.wasm"
    export_wasm ic-git-build "$split_out" "$split_wasm" "$split.wasm"
    export_wasm ic-git-build "$split_out.gz" "$split_gz" "$split.wasm.gz"
    label=${split%_canister}  # authority, git: the labels the native path prints
    printf '%-20s: %s\n' "$label raw sha256" "$split_wasm"
    printf '%-20s: %s\n' "$label sha256" "$split_gz"
    printf '%-20s: %s\n' "$label artifact" "$split_out.gz"
    printf -v "built_$label" '%s' "$split_gz"
  done
  # The governor, built in the same container run (Dockerfile.build).
  gov_wasm=$(echo "$hashes" | awk '$2=="governor.wasm"{print $1}')
  gov_gz=$(echo "$hashes" | awk '$2=="governor.wasm.gz"{print $1}')
  if [ -n "$gov_gz" ]; then
    gov_out="target/reproducible/governor-${commit:0:7}.wasm.gz"
    export_wasm ic-git-build "$gov_out" "$gov_gz" governor.wasm.gz
    echo "governor raw sha256 : $gov_wasm"
    echo "governor sha256     : $gov_gz"
    echo "governor artifact   : $gov_out"
  fi
  # The site host module (docs/LARGE_SITES.md, section 1), built first in
  # the same run: the git canister carries these bytes and installs them in
  # every site host, and the ic-git#site-host record names their hash.
  host_wasm=$(echo "$hashes" | awk '$2=="site_host.wasm"{print $1}')
  host_gz=$(echo "$hashes" | awk '$2=="site_host.wasm.gz"{print $1}')
  if [ -n "$host_gz" ]; then
    host_out="target/reproducible/site_host-${commit:0:7}.wasm.gz"
    export_wasm ic-git-build "$host_out" "$host_gz" site_host.wasm.gz
    echo "site host raw sha256: $host_wasm"
    echo "site host sha256    : $host_gz"
    echo "site host artifact  : $host_out"
  fi
  # The resolved base-image digest belongs in the attested BuildDescriptor
  # (docs/ATTESTATION.md): the Dockerfile pins a tag by default, and a tag can
  # move. Print what was actually used so verified.json can record it.
  base_digest=$(docker image inspect --format '{{join .RepoDigests ","}}' "$base_image" 2>/dev/null || true)
  base_digest=${base_digest:-unknown}
  dfx_version=$(sed -n 's/^ARG DFX_VERSION=//p' "$ctx/Dockerfile.build" | head -1)
  echo "base image digest   : $base_digest"
  echo "dfx (in container)  : $dfx_version"
else
  command -v dfx >/dev/null || { echo "dfx not found; try --docker" >&2; exit 1; }
  # Assert the committed lockfile actually resolves the manifest before
  # building. dfx does not pass --locked to cargo, and CARGO_NET_LOCKED is not
  # a Cargo setting -- measured against cargo 1.94.1, it does not prevent a
  # rewrite -- so without this a stale Cargo.lock is silently updated and the
  # resulting hash describes dependency versions nobody attested.
  cargo metadata --locked --format-version 1 >/dev/null
  lock_before=$(shasum -a 256 Cargo.lock | awk '{print $1}')
  # The same path normalization the container applies, from the same file, so
  # the native and container hashes cannot drift apart. Without it the native
  # hash is a function of this machine's cargo registry location.
  . ./tools/build-env.sh
  # The site host module first: the git canister carries it (crates/git/
  # build.rs). Gzipped by this machine's gzip, which may not be the
  # container's: the container's hashes are the ones a record names.
  ./tools/build-site-host.sh
  echo "site host sha256    : $(shasum -a 256 target/site-host/site_host.wasm.gz | awk '{print $1}')"
  built=
  # The two modules, built as the container builds them (Dockerfile.build:
  # --check, which needs no canister id).
  for name in authority git_canister; do
    dfx build --check "$name" >/dev/null
    label=${name%_canister}
    split_wasm=.dfx/local/canisters/$name/$name.wasm
    printf '%-20s: %s\n' "$label raw sha256" "$(shasum -a 256 "$split_wasm" | awk '{print $1}')"
    split_gz=$(gzip -9 -n -c "$split_wasm" | shasum -a 256 | awk '{print $1}')
    printf '%-20s: %s\n' "$label sha256" "$split_gz"
    printf -v "built_$label" '%s' "$split_gz"
  done
  if [ "$(shasum -a 256 Cargo.lock | awk '{print $1}')" != "$lock_before" ]; then
    echo "Cargo.lock changed during the build; the artifact does not match the" >&2
    echo "committed lockfile. Restore it (git checkout -- Cargo.lock) or commit" >&2
    echo "the update deliberately, then rebuild." >&2
    exit 1
  fi
fi
[ -z "$built" ] || echo "combined sha256     : $built  (an older recipe's; no mainnet canister runs it)"

if [ "$do_check" = 1 ]; then
  # Each split module against the hash the IC reports for its canister.
  # A read needs no identity, and dfx refuses insecurely stored ones on
  # mainnet (a fresh CI runner's default identity is exactly that), so ask
  # as anonymous unless the caller says otherwise. dfx still verifies the
  # certificate, so the hash is the subnet's word, not the boundary node's.
  # The native path's .gz is this machine's gzip's, which may not be the
  # container's: only --docker hashes are the ones a record names.
  info_err=$(mktemp)
  cleanup_paths+=("$info_err")
  verdict=0
  for pair in "authority:$AUTHORITY" "git:$GIT"; do
    label=${pair%%:*} id=${pair#*:}
    want_var="built_$label"
    want=${!want_var:-}
    if [ -z "$want" ]; then
      echo "no $label module was built (a recipe before the split); nothing to compare for $id" >&2
      [ "$verdict" = 1 ] || verdict=3
      continue
    fi
    # `|| onchain=""` is load-bearing: a plain assignment takes the
    # pipeline's status, so under set -e/pipefail a failed read would end
    # the run here with no verdict at all.
    onchain=$(dfx canister --network ic --identity "${DFX_IDENTITY:-anonymous}" info "$id" 2>"$info_err" \
              | awk '/Module hash/{sub(/^0x/, "", $3); print $3}') || onchain=""
    if [ -z "$onchain" ]; then
      printf 'on-chain module hash: %s <unreadable>\n' "$label"
      echo "could not read $id's module hash -- this is NOT a mismatch." >&2
      if command -v dfx >/dev/null; then
        sed 's/^/  dfx: /' "$info_err" >&2 || true
      else
        echo "  dfx not found on PATH (--docker does not need it, --check does;" >&2
        echo "  or read it at https://dashboard.internetcomputer.org/canister/$id)" >&2
      fi
      [ "$verdict" = 1 ] || verdict=3
      continue
    fi
    printf 'on-chain module hash: %s %s\n' "$label" "$onchain"
    if [ "$want" = "$onchain" ]; then
      echo "MATCH -- $id ($label) is running exactly this source."
    else
      echo "MISMATCH -- $id ($label) runs other code than this tree builds."
      echo "(expected mid-release, or after local edits; rebuild the commit its record names to compare.)"
      verdict=1
    fi
  done
  exit "$verdict"
fi
