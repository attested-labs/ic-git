#!/usr/bin/env bash
# End-to-end pass on a throwaway local replica, run before a mainnet upgrade.
#
# Starts its own network (--system-canisters: the ICP ledger and the CMC at
# their mainnet ids) from a temporary project directory on its own port, so
# a replica you already run is not touched. Deploys the current checkout's
# canister and drives it the way users do: dfx calls, and real git over HTTP
# through the local gateway. Every check prints PASS or FAIL; the script
# exits non-zero if any failed.
#
#   tools/e2e-local.sh                 # the whole pass, on the authority and
#                                      # git canisters (docs/CANISTER_SPLIT.md)
#   KEEP=1 tools/e2e-local.sh          # leave the network running after
#   E2E_PORT=4960 tools/e2e-local.sh   # another port (default 4950)
#   NAMES_REPO=../ic-name-service ...  # where ic-name-service is (optional)
#   BASE_REF=v0.3.8 tools/e2e-local.sh # the release to upgrade from (default:
#                                      # the newest tag; v0.3.8 or later);
#                                      # BASE_REF=none skips
#   BASE_MODULES=dir BASE_REF=v0.3.30 tools/e2e-local.sh
#                                      # the release to upgrade from as
#                                      # built modules, for one this
#                                      # history has no tag of: dir holds
#                                      # authority_canister.wasm,
#                                      # git_canister.wasm, authority.did
#                                      # and git.did of that release
#
# Identities: e2e-local (controller and operator) and e2e-tenant (a paying,
# non-operator user), plaintext and local-only, created if missing. Never
# use them on mainnet.
#
# Covered: ICP deposit through the CMC; a push its owner's balance does
# not cover, refused at the advertisement and before it is taken in, and
# one refused once taken in charged for its bytes; a blob whose zlib stream
# git refuses, stored with one git reads, cloned whole, and the store's
# walk for such streams; the push-certificate nonce; signed
# pushes (bound token unsigned, wrong key, unbound before and after
# require_signed_push, GPG-signed with an unbound token); a history too
# large for one push, uploaded with tools/ic-upload.mjs (a 3 MB file in
# parts, the tip staged, a push of nothing); a site with a 6 MB script,
# served in certified chunks that the verifying gateway joins (GET, HEAD,
# a range of it, at the canister host and at a domain), and its 200.html
# at every miss; token listing and
# revoke by id; the operator guard on the EVM, Solana and seeding calls;
# the approval-gated site (hidden until approved, rollback on a withdrawn
# approval); an approval-gated deploy of a .wat app into the
# repo's app canister, its certified module hash, and the ic-name-service
# announce; an upgrade in place; an upgrade from the previous release
# (BASE_REF) over state that release wrote through its own API -- a
# signing-required repo with a key-bound token and a gated site behind its
# tip, checking the state carries over unchanged and each rule still holds,
# and membership, votes and a name that only maps to a label; the governor's whole life against a
# second ic-git (docs/GOVERNOR.md: made immutable, an upgrade staged and
# voted, the policy grown, an objection, a withdrawal, the handover); the
# freeze and the copy (docs/CANISTER_SPLIT.md, step 13: the git side
# frozen, its writes refused naming the cut, a second git canister pulling
# every record in pages, and both digests agreeing); the console's
# query-backed reads through the page's own code, and the /api reads; and
# last, the old host's URLs (step 16.6: the authority redirects the remotes
# and sites it served before the cut: a site in curl, a remote in git,
# which fetches through it).
#
# The flows run against the authority and git canisters: the git canister
# is governed before the authority names it (the setter's rule), each side
# refuses the other's messages from anyone else, a job larger than a
# message crosses in chunks, deploy_now's job comes back staged, each
# canister is upgraded in place (the git canister by its governor), and a
# second authority is upgraded while a mirror write its stopped git
# canister has not taken is still pending, which post_upgrade leaves to
# the retry. Until 2026-12 a default run used a third build, both sides in
# one canister, which no deployment ran after the cut of 2026-11.
#
# Not covered: wallet writes (OISY signs mainnet only), the EVM leg (no EVM
# RPC locally), ICP recovery paths (lost reply, refund), expiry by time.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PORT=${E2E_PORT:-4950}
KEEP=${KEEP:-0}
# What the status of a deploy whose source nests too deeply says.
DEEP_OUTCOME=${DEEP_OUTCOME:-nested too deeply}
# The release a mainnet upgrade starts from: by default the newest tag. Set
# it to what mainnet actually runs (tools/check-module-hash.sh says whether
# that is a recorded release).
BASE_REF=${BASE_REF-$(git -C "$(dirname "$0")/.." describe --tags --abbrev=0 2>/dev/null || true)}
NAMES_REPO=${NAMES_REPO:-$ROOT/../ic-name-service}
OP=e2e-local
TEN=e2e-tenant
# Two more voters, for the objections section: 1 of 3 lets one objection be
# outweighed by one more approval.
V1=e2e-voter1
V2=e2e-voter2
ICP_LEDGER=ryjl3-tyaaa-aaaaa-aaaba-cai
CMC=rkp4c-7iaaa-aaaaa-aaaca-cai
WORK=$(mktemp -d "${TMPDIR:-/tmp}/ic-git-e2e.XXXXXX")

PASSED=0
FAILED=0
pass() { PASSED=$((PASSED + 1)); printf 'PASS  %s\n' "$1"; }
fail() { FAILED=$((FAILED + 1)); printf 'FAIL  %s\n      got: %s\n' "$1" "$(printf '%s' "$2" | tr '\n' ' ' | cut -c1-300)"; }
# expect NAME TEXT PATTERN: pass if TEXT contains PATTERN (grep -E).
expect() { if printf '%s' "$2" | grep -qE -- "$3"; then pass "$1"; else fail "$1" "$2"; fi; }
# refuse NAME TEXT PATTERN: pass if TEXT does not contain PATTERN.
refuse() { if printf '%s' "$2" | grep -qE -- "$3"; then fail "$1" "$2"; else pass "$1"; fi; }
section() { printf '\n== %s\n' "$1"; }
flat() { printf '%s' "$1" | tr '\n' ' '; }

cleanup() {
  [ -z "${DNS_PID:-}" ] || kill "$DNS_PID" 2>/dev/null || true
  if [ "$KEEP" = 1 ]; then
    printf '\nnetwork left running on 127.0.0.1:%s (project %s); stop it with: (cd %s && dfx stop)\n' "$PORT" "$WORK" "$WORK"
  else
    (cd "$WORK" && dfx stop >/dev/null 2>&1) || true
  fi
  if [ -d "$WORK/base-src" ]; then
    git -C "$ROOT" worktree remove --force "$WORK/base-src" >/dev/null 2>&1 || true
  fi
  [ "$KEEP" = 1 ] || rm -rf "$WORK"
}
trap cleanup EXIT

for tool in dfx git ssh-keygen curl cargo python3 node; do
  command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 2; }
done
# Read the list first: grep -q closing the pipe early makes dfx abort.
IDS=$(dfx identity list 2>/dev/null)
for id in "$OP" "$TEN" "$V1" "$V2"; do
  printf '%s\n' "$IDS" | grep -qx "$id" || dfx identity new "$id" --storage-mode plaintext >/dev/null 2>&1
done

# dfx call through the throwaway project, without dfx's candid-metadata
# warnings. Never fails: the checks judge the output.
call() {
  local who=$1; shift
  (cd "$WORK" && dfx canister call "$@" --identity "$who" 2>&1) \
    | grep -v -e '^WARNING' -e '"metadata"' -e '^   {$' -e '"name": "candid:service"' -e '^   }$' -e '^]$' || true
}
ok_text() { sed -n 's/.*Ok = "\([^"]*\)".*/\1/p'; }
# ic WHO METHOD ARGS...: the call, to whichever canister has the method.
# The git canister has the
# methods of GIT_METHODS (read from the two candid files once they are
# known, below) and the authority the rest (docs/CANISTER_SPLIT.md, step
# 12, "Where the endpoints land").
GIT_METHODS=
ic() {
  local who=$1 m=$2; shift 2
  if [[ "$GIT_METHODS" != *" $m "* ]]; then
    call "$who" authority "$m" "$@"
  else
    call "$who" git "$m" "$@"
  fi
}
# The method names a candid service declares, one per line.
did_methods() { awk '/^service/ { s = 1 } s' "$1" | sed -n 's/^  \([a-z_0-9]*\) *:.*/\1/p' | sort; }

# The DNS lookups that prove a site's domains (crates/authority/src/
# dns_proof.rs) go to a stand-in for the two resolvers, which the build
# names in place of the real ones (a release is built without it). What
# it holds is $DNS_RECORDS, written by `dns`; what it was asked, $DNS_ASKED.
DOH_PORT=${E2E_DOH_PORT:-8053}
DNS_RECORDS=$WORK/dns.json
DNS_ASKED=$WORK/dns-asked.log
dns() { printf '%s' "$1" >"$DNS_RECORDS"; }
dns '{}'
: >"$DNS_ASKED"
python3 "$ROOT/tools/e2e-dns.py" "$DOH_PORT" "$DNS_RECORDS" "$DNS_ASKED" &
DNS_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
  curl -sf "http://127.0.0.1:$DOH_PORT/a?name=up&type=TXT" >/dev/null && break
  kill -0 "$DNS_PID" 2>/dev/null || { echo "the DNS stand-in did not start: is 127.0.0.1:$DOH_PORT taken? (E2E_DOH_PORT)" >&2; exit 2; }
  sleep 0.3
done
: >"$DNS_ASKED"
export IC_GIT_DOH="http://127.0.0.1:$DOH_PORT/a,http://127.0.0.1:$DOH_PORT/b"
# The local gateway's host, for which the build certifies the canister's
# own answers beside <id>.icp0.io (crates/git/src/certify.rs, `here`).
export IC_GIT_LOCAL_HOSTS="localhost:$PORT"

section "build"
# The site host module first: the git canister carries it (crates/git/
# build.rs, docs/LARGE_SITES.md, section 1).
(cd "$ROOT" && ./tools/build-site-host.sh)
(cd "$ROOT" && cargo build -q --target wasm32-unknown-unknown --release -p authority_canister -p git_canister -p governor_canister)
REL=$ROOT/target/wasm32-unknown-unknown/release
# A second build of the git canister: the same code, carrying another site
# host module (the same wasm gzipped at another level, so another hash),
# which "a site host, upgraded" upgrades to and back. It is made in the
# same target directory, so the first build is kept in $WORK.
cp "$REL/git_canister.wasm" "$WORK/"
gzip -1 -n -c "$REL/site_canister.wasm" >"$WORK/site_host_variant.wasm.gz"
(cd "$ROOT" && IC_GIT_SITE_HOST_WASM="$WORK/site_host_variant.wasm.gz" cargo build -q --target wasm32-unknown-unknown --release -p git_canister)
cp "$REL/git_canister.wasm" "$WORK/git_canister_variant.wasm"
GITC_VARIANT=$WORK/git_canister_variant.wasm
AUTH_WASM=$REL/authority_canister.wasm
AUTH_DID=$ROOT/canisters/authority/authority.did
GITC_WASM=$WORK/git_canister.wasm
GITC_DID=$ROOT/canisters/git/git.did
# What only the git canister answers: the rest a call for either reaches
# on the authority (create_repo, the allowlist, the ICRC methods).
GIT_METHODS=" $(comm -23 <(did_methods "$GITC_DID") <(did_methods "$AUTH_DID") | tr '\n' ' ')"
GOV_WASM=$REL/governor_canister.wasm
NAMES_WASM=
if [ -d "$NAMES_REPO/canisters/names" ]; then
  (cd "$NAMES_REPO" && cargo build -q --target wasm32-unknown-unknown --release -p name_canister)
  NAMES_WASM=$NAMES_REPO/target/wasm32-unknown-unknown/release/name_canister.wasm
fi
echo "ic-git wasm: $AUTH_WASM and $GITC_WASM${NAMES_WASM:+; ic-name-service wasm: $NAMES_WASM}"
BASE_AUTH_WASM=
if [ -n "${BASE_MODULES:-}" ]; then
  # The release as it was built, where this history holds no tag of it
  # (the history begins after v0.3.30, what mainnet ran then): the
  # modules a release's record names, and the interfaces of its tag.
  for f in authority_canister.wasm git_canister.wasm authority.did git.did; do
    [ -f "$BASE_MODULES/$f" ] || { echo "BASE_MODULES: $BASE_MODULES/$f is missing" >&2; exit 1; }
  done
  BASE_MODULES=$(cd "$BASE_MODULES" && pwd)
  BASE_REF=${BASE_REF:-$(basename "$BASE_MODULES")}
  BASE_AUTH_WASM=$BASE_MODULES/authority_canister.wasm
  BASE_GITC_WASM=$BASE_MODULES/git_canister.wasm
  BASE_AUTH_DID=$BASE_MODULES/authority.did
  BASE_GITC_DID=$BASE_MODULES/git.did
  echo "base release $BASE_REF, as built: $BASE_AUTH_WASM and $BASE_GITC_WASM"
elif [ -n "$BASE_REF" ] && [ "$BASE_REF" != none ]; then
  # Built from a worktree of the release, into its own target dir so later
  # runs reuse it.
  BASE_SRC=$WORK/base-src
  # v0.3.9 is the first release with the two canisters (the split's step
  # 12): an upgrade from one module of both sides is the cut of 2026-11,
  # which mainnet has made and this build no longer rehearses.
  if [ ! -d "$BASE_SRC" ]; then git -C "$ROOT" worktree add -q --detach "$BASE_SRC" "$BASE_REF"; fi
  if [ ! -d "$BASE_SRC/canisters/authority" ]; then
    echo "BASE_REF $BASE_REF has no authority canister; upgrades from before the canister split are no longer supported" >&2
    exit 1
  fi
  BASE_AUTH_DID=$BASE_SRC/canisters/authority/authority.did
  BASE_GITC_DID=$BASE_SRC/canisters/git/git.did
  # The base runs no site host of its own (releases from v0.3.27 refuse to
  # build without the module unless told so).
  (cd "$BASE_SRC" && IC_GIT_SITE_HOST_WASM=none CARGO_TARGET_DIR="$ROOT/target/e2e-base" cargo build -q --target wasm32-unknown-unknown --release -p authority_canister -p git_canister)
  BASE_AUTH_WASM=$ROOT/target/e2e-base/wasm32-unknown-unknown/release/authority_canister.wasm
  BASE_GITC_WASM=$ROOT/target/e2e-base/wasm32-unknown-unknown/release/git_canister.wasm
  echo "base release $BASE_REF: $BASE_AUTH_WASM and $BASE_GITC_WASM"
fi

section "network"
NAMES_ENTRY=
if [ -n "$NAMES_WASM" ]; then
  NAMES_ENTRY=",
    \"names\": { \"type\": \"custom\", \"wasm\": \"$NAMES_WASM\", \"candid\": \"$NAMES_REPO/canisters/names/names.did\", \"build\": [] }"
fi
# "git" is the git canister and "authority" the authority; "gitgov" is the
# git canister's governor (the authority is left to the operator). "ruled"
# is a second authority, the governor's own section's target; "copy" a
# second git canister, which imports the first; the "base-" three run the
# release the upgrade section starts from, and the "pending-" three the
# upgrade with a mirror write pending.
cat > "$WORK/dfx.json" <<EOF
{
  "version": 1,
  "canisters": {
    "git": { "type": "custom", "wasm": "$GITC_WASM", "candid": "$GITC_DID", "build": [] },
    "authority": { "type": "custom", "wasm": "$AUTH_WASM", "candid": "$AUTH_DID", "build": [] },
    "gitgov": { "type": "custom", "wasm": "$GOV_WASM", "candid": "$ROOT/canisters/governor/governor.did", "build": [] },
    "base-auth": { "type": "custom", "wasm": "$AUTH_WASM", "candid": "$AUTH_DID", "build": [] },
    "base-git": { "type": "custom", "wasm": "$GITC_WASM", "candid": "$GITC_DID", "build": [] },
    "base-gov": { "type": "custom", "wasm": "$GOV_WASM", "candid": "$ROOT/canisters/governor/governor.did", "build": [] },
    "ruled": { "type": "custom", "wasm": "$AUTH_WASM", "candid": "$AUTH_DID", "build": [] },
    "copy": { "type": "custom", "wasm": "$GITC_WASM", "candid": "$GITC_DID", "build": [] },
    "copygov": { "type": "custom", "wasm": "$GOV_WASM", "candid": "$ROOT/canisters/governor/governor.did", "build": [] },
    "governor": { "type": "custom", "wasm": "$GOV_WASM", "candid": "$ROOT/canisters/governor/governor.did", "build": [] },
    "pending-auth": { "type": "custom", "wasm": "$AUTH_WASM", "candid": "$AUTH_DID", "build": [] },
    "pending-git": { "type": "custom", "wasm": "$GITC_WASM", "candid": "$GITC_DID", "build": [] },
    "pending-gov": { "type": "custom", "wasm": "$GOV_WASM", "candid": "$ROOT/canisters/governor/governor.did", "build": [] }$NAMES_ENTRY
  },
  "networks": { "local": { "bind": "127.0.0.1:$PORT", "type": "ephemeral" } }
}
EOF
(cd "$WORK" && dfx start --background --clean --system-canisters >"$WORK/replica.log" 2>&1)
T=$(dfx identity get-principal --identity "$TEN")
OPP=$(dfx identity get-principal --identity "$OP")
# The dfx name of the canister that holds accounts and repos: what the
# controller checks below are made against.
AUTH=git
AUTH=authority
# More than the git canister: the funding section below raises the
# floor past what the git canister holds, and the authority never sends
# what would leave itself under the floor.
(cd "$WORK" && dfx canister create authority --identity "$OP" --no-wallet --with-cycles 400000000000000 >/dev/null 2>&1)
(cd "$WORK" && dfx canister install authority --identity "$OP" --wasm "$AUTH_WASM" >/dev/null 2>&1)
A=$(cd "$WORK" && dfx canister id authority)
(cd "$WORK" && dfx canister create git --identity "$OP" --no-wallet --with-cycles 50000000000000 >/dev/null 2>&1)
(cd "$WORK" && dfx canister install git --identity "$OP" --wasm "$GITC_WASM" --argument "(record { authority = principal \"$A\" })" >/dev/null 2>&1)
G=$(cd "$WORK" && dfx canister id git)
section "the git canister is named once it is governed"
# docs/CANISTER_SPLIT.md, step 12: the setter checks, through canister_info,
# that one canister alone controls the git canister and that it has no
# controllers itself -- a governor. Until then nothing crosses.
expect "the authority is not its own git canister" "$(call "$OP" authority set_git_canister "(principal \"$A\")")" 'its own git canister'
expect "a git canister controlled by a person is refused" "$(call "$OP" authority set_git_canister "(principal \"$G\")")" 'controller|canister_info'
expect "  ...and nothing is named" "$(call "$OP" authority get_git_canister --query)" '^\(null\)$'
expect "  ...so a repo cannot be created yet" "$(call "$OP" authority create_repo '("too-early")')" 'not named yet|not delivered'
(cd "$WORK" && dfx canister create gitgov --identity "$OP" --no-wallet --with-cycles 20000000000000 >/dev/null 2>&1)
(cd "$WORK" && dfx canister install gitgov --identity "$OP" --wasm "$GOV_WASM" \
  --argument "(record { target = principal \"$G\"; approvers = vec { principal \"$OPP\" }; threshold = 1 : nat32; after_upgrade = opt \"registry_publish_canister\" })" >/dev/null 2>&1)
GITGOV=$(cd "$WORK" && dfx canister id gitgov)
(cd "$WORK" && dfx canister update-settings gitgov --remove-controller "$OPP" --yes --identity "$OP" >/dev/null 2>&1)
(cd "$WORK" && dfx canister update-settings git --set-controller "$GITGOV" --yes --identity "$OP" >/dev/null 2>&1)
expect "governed by a governor with no controllers: named" "$(call "$OP" authority set_git_canister "(principal \"$G\")")" 'Ok'
expect "  ...the same again is fine" "$(call "$OP" authority set_git_canister "(principal \"$G\")")" 'Ok'
expect "  ...another is refused: named once" "$(call "$OP" authority set_git_canister "(principal \"$A\")")" 'named once'
expect "  ...a tenant cannot name it" "$(call "$TEN" authority set_git_canister "(principal \"$G\")")" 'is not an operator'
expect "the authority knows its git canister" "$(call "$OP" authority get_git_canister --query)" "principal \"$G\""
expect "the git canister knows its authority" "$(ic "$OP" get_authority --query)" "principal \"$A\""
# Called on the git canister by name: the router would send these to the
# authority, which has create_repo for people and no set_approved.
expect "the authority's messages are refused from anyone else" "$(call "$OP" git set_approved '(record { repo = "x"; seq = 1 : nat64; approved = null; retry = null })')" 'only the authority may call this'
expect "  ...create_repo on the git canister too" "$(call "$OP" git create_repo '(record { name = "x" })')" 'only the authority may call this'
expect "the git canister's messages likewise" "$(call "$OP" authority charge_push '(record { repo = "x"; bytes = 1 : nat64 })')" 'only the git canister may call this'
expect "  ...submit_job too" "$(call "$OP" authority submit_job '(record { seq = 1 : nat64; repo = "x"; commit = "0"; staged = 0 : nat32; tail = blob "" })')" 'only the git canister may call this'
expect "the git host has no feed" "$(curl -s -o /dev/null -w '%{http_code}' "http://$G.raw.localhost:$PORT/feed")" '^404$'
# The git canister's record (step 12d): its controller asks it, it asks
# the authority, and nobody else may ask either.
expect "only a controller may ask the git canister for its record" "$(call "$OP" git registry_publish_canister "(\"$(printf 'a%.0s' $(seq 40))\", \"$(printf 'b%.0s' $(seq 64))\")")" 'only a controller'
expect "  ...and only the git canister may ask the authority to publish it" "$(call "$OP" authority publish_git_record "(record { commit = \"$(printf 'a%.0s' $(seq 40))\"; module_sha256 = \"$(printf 'b%.0s' $(seq 64))\" })")" 'only the git canister may call this'
expect "the git canister says what it holds" "$(call "$OP" git cycle_balance --query)" '^\([0-9_]+ : nat64\)$'
# HTTP: git, /site/ and the git half of /api on the git canister; the
# authority's half of /api and the feeds on the authority.
HOST="$G.raw.localhost:$PORT"
AHOST="$A.raw.localhost:$PORT"
echo "ic-git $G on 127.0.0.1:$PORT${A:+; authority $A}; tenant $T"

section "ICP deposit"
call anonymous "$ICP_LEDGER" icrc1_transfer "(record { to = record { owner = principal \"$T\"; subaccount = null }; amount = 10_000_000_000 : nat; fee = null; memo = null; from_subaccount = null; created_at_time = null })" >/dev/null
call "$TEN" "$ICP_LEDGER" icrc2_approve "(record { spender = record { owner = principal \"$A\"; subaccount = null }; amount = 100_010_000 : nat; expected_allowance = null; expires_at = null; fee = null; memo = null; from_subaccount = null; created_at_time = null })" >/dev/null
RATE=$(call "$OP" "$CMC" get_icp_xdr_conversion_rate '()' --query | sed -n 's/.*xdr_permyriad_per_icp = \([0-9_]*\).*/\1/p' | tr -d _)
OUT=$(ic "$TEN" deposit_from_icp '(100_000_000 : nat64)')
expect "deposit_from_icp credits exactly the CMC's cycles for 1 ICP" "$(echo "$OUT" | tr -d _)" "Ok = $((RATE * 100000000)) "
expect "nothing left pending" "$(ic "$TEN" pending_icp_deposits)" '\(vec \{\}\)'

# docs/EVM_GAS.md, section 3. There is no ckETH here: the local ICP
# ledger stands in for it, being ICRC-2 like any ck ledger, and amounts
# are its base units either way. Its fee is 10_000.
section "gas balance"
bal_of() { call anonymous "$ICP_LEDGER" icrc1_balance_of "(record { owner = principal \"$1\"; subaccount = null })" --query | tr -d '_ \n'; }
expect "a tenant may not set the gas ledger" "$(ic "$TEN" set_gas_ledger "(opt principal \"$ICP_LEDGER\")")" 'is not an operator'
ic "$OP" set_gas_ledger "(opt principal \"$ICP_LEDGER\")" >/dev/null
expect "the gas ledger is the one the operator set" "$(ic "$TEN" get_gas_ledger --query)" "Ok = principal \"$ICP_LEDGER\""
expect "a deposit under ten ledger fees is refused" "$(ic "$TEN" deposit_gas '(99_999 : nat)')" 'deposit at least 100000 units'
call "$TEN" "$ICP_LEDGER" icrc2_approve "(record { spender = record { owner = principal \"$A\"; subaccount = null }; amount = 50_010_000 : nat; expected_allowance = null; expires_at = null; fee = null; memo = null; from_subaccount = null; created_at_time = null })" >/dev/null
HELD=$(bal_of "$A")
expect "deposit_gas credits the amount whole" "$(ic "$TEN" deposit_gas '(50_000_000 : nat)' | tr -d _)" 'Ok = 50000000 '
expect "  ...which the ledger moved into ic-git's account" "$(bal_of "$A")" "^\($(( ${HELD//[!0-9]/} + 50000000 )):nat\)$"
expect "  ...and the gas balance says so" "$(ic "$TEN" get_gas_account "(principal \"$T\")" --query | tr -d _)" 'available = 50000000 '
expect "a deposit past the allowance is refused, and credits nothing" "$(ic "$TEN" deposit_gas '(1_000_000 : nat)')" 'InsufficientAllowance'
expect "  ...the balance is as it was" "$(ic "$TEN" get_gas_account "(principal \"$T\")" --query | tr -d _)" 'available = 50000000 '
expect "a withdrawal past the balance is refused before it is taken" "$(ic "$TEN" withdraw_gas '(50_000_001 : nat)')" 'less than the 50000001 units'
MINE=$(bal_of "$T")
expect "withdraw_gas leaves the rest available" "$(ic "$TEN" withdraw_gas '(20_000_000 : nat)' | tr -d _)" 'Ok = 30000000 '
expect "  ...and the tenant has it, less one ledger fee" "$(bal_of "$T")" "^\($(( ${MINE//[!0-9]/} + 19990000 )):nat\)$"
expect "  ...and the balance counts it withdrawn" "$(ic "$TEN" get_gas_account "(principal \"$T\")" --query | tr -d _)" 'withdrawn = 20000000 '
expect "nobody else may finish a tenant's gas transfer" "$(ic "$V1" finish_gas_transfer '(1 : nat64)')" 'has no gas transfer 1'
expect "no gas transfer left pending" "$(ic "$TEN" pending_gas_transfers --query)" '\(vec \{\}\)'
# Section 4: nothing is held or charged here, since there is no chain to
# send to; the reservation and the settlement are unit-tested in gas.rs.
expect "nothing is reserved of the balance" "$(ic "$TEN" get_gas_account "(principal \"$T\")" --query | tr -d _)" '"?reserved"? = 0 '
expect "  ...no transaction holds any" "$(ic "$TEN" gas_holds --query)" '\(vec \{\}\)'
expect "  ...and none has been charged" "$(ic "$TEN" get_gas_charges "(principal \"$T\")" --query)" 'Ok = vec \{\}'
TOTALS=$(ic "$TEN" get_gas_totals --query | tr -d ' \n')
expect "the EOA has spent nothing for anyone" "$TOTALS" 'spent=0:nat'
expect "  ...and the markup has collected nothing" "$TOTALS" 'markup=0:nat'
expect "a tenant may not release a hold" "$(ic "$TEN" gas_release_hold '(1 : nat64)')" 'is not an operator'
expect "  ...and the operators find none to release" "$(ic "$OP" gas_release_hold '(1 : nat64)')" 'no gas hold 1'
expect "a tenant may not settle a hold at an amount" "$(ic "$TEN" gas_settle_hold '(1 : nat64, 21000 : nat, 1 : nat)')" 'is not an operator'
expect "  ...and the operators find no hold to settle" "$(ic "$OP" gas_settle_hold '(1 : nat64, 21000 : nat, 1 : nat)')" 'no gas hold 1'
expect "a tenant may not settle a failed gas transfer" "$(ic "$TEN" gas_resolve_failed '(1 : nat64, true)')" 'is not an operator'
expect "  ...and the operators find none to settle" "$(ic "$OP" gas_resolve_failed '(1 : nat64, true)')" 'no failed gas transfer 1'
expect "  ...none listed" "$(ic "$OP" failed_gas_transfers --query)" '^\(vec \{\}\)$'
# Section 4's surplus: nothing has been marked up here, so nothing to credit.
expect "a tenant may not credit the surplus" "$(ic "$TEN" gas_credit_surplus)" 'is not an operator'
expect "  ...and the operators credit none, with none collected" "$(ic "$OP" gas_credit_surplus)" 'Ok = 0 : nat'
TOTALS=$(ic "$TEN" get_gas_totals --query | tr -d ' \n')
expect "the books show no refill cost" "$TOTALS" 'refill_costs=0:nat'
expect "  ...and nothing credited" "$TOTALS" 'credited=0:nat'
ic "$OP" set_gas_ledger '(null)' >/dev/null

section "push certificates"
KEY=$WORK/key
ssh-keygen -q -t ed25519 -N "" -C e2e@local -f "$KEY"
ssh-keygen -q -t ed25519 -N "" -C other@local -f "$WORK/otherkey"
ic "$TEN" create_repo '("e2e-app")' >/dev/null
BOUND=$(ic "$TEN" create_push_token "(\"e2e-app\", opt (7 : nat32), opt \"$(cat "$KEY.pub")\")" | ok_text)
PLAIN=$(ic "$TEN" create_push_token '("e2e-app", null, null)' | ok_text)
URL="http://ic:$BOUND@$HOST/e2e-app.git"
PURL="http://ic:$PLAIN@$HOST/e2e-app.git"
expect "receive-pack advertises push-cert=<nonce>" "$(curl -s "http://ic:$BOUND@$HOST/e2e-app.git/info/refs?service=git-receive-pack" | tr '\0' ' ')" 'push-cert=[0-9]+-[0-9a-f]{32}'

W=$WORK/work
git init -q -b main "$W"
git -C "$W" config user.name E2E
git -C "$W" config user.email e2e@local
mkdir -p "$W/site"
commit() { printf '%s\n' "$2" >"$W/$1"; git -C "$W" add -A; git -C "$W" commit -qm "$3"; }
signed() { git -C "$W" -c gpg.format=ssh -c user.signingkey="${2:-$KEY.pub}" push --signed "$1" main 2>&1; }
commit site/index.html '<!doctype html><title>v1</title><h1>one</h1>' v1
expect "bound token, unsigned: refused with the key and the fix" "$(git -C "$W" push "$URL" main 2>&1)" 'remote rejected.*bound to the SSH key SHA256:.*gpg.format ssh'
expect "bound token, signed: accepted" "$(signed "$URL")" 'new branch'
commit site/b.txt b v2
expect "signed by another key: refused, naming both keys" "$(signed "$URL" "$WORK/otherkey.pub")" 'remote rejected.*not by the key bound'
OUT=$(git -C "$W" push "$PURL" main 2>&1 || true)
expect "unbound token, not required: accepted" "$OUT" 'main -> main'
refuse "  ...and not rejected" "$OUT" 'rejected'
# The deploy branch moves forward only: a push that deletes it is refused,
# or a delete and a create would put any history on it.
expect "a push deleting the deploy branch is refused" "$(git -C "$W" push "$PURL" :main 2>&1 || true)" 'remote rejected.*deploy branch is not deleted'
# A push naming a ref outside refs/, which no git client sends (since
# 2026-12 held to git's whole check-ref-format, store::check_ref_name): the
# request is refused as it is read, with the reason, and charged for its
# bytes, as every push taken in is (since 2026-11; before, nothing was
# charged, and before that it was charged and then trapped where the ref
# was written).
ten_balance() { ic "$TEN" get_account "(principal \"$T\")" --query | sed -n 's/.*balance = \([0-9_]*\).*/\1/p' | tr -d _; }
python3 -c 'import sys; l = b"%s %s HEAD\0 report-status\n" % (b"0" * 40, sys.argv[1].encode()); sys.stdout.buffer.write(b"%04x" % (len(l) + 4) + l + b"0000")' "$(git -C "$W" rev-parse HEAD)" >"$WORK/badref.bin"
BALR=$(ten_balance)
expect "a push naming a ref outside refs/ is refused, with the reason" "$(curl -s -u "ic:$PLAIN" -H 'Content-Type: application/x-git-receive-pack-request' --data-binary "@$WORK/badref.bin" "http://$HOST/e2e-app.git/git-receive-pack" | tr -d '\0')" 'unpack "HEAD" is not a ref name git takes: a ref is kept under refs/'
expect "  ...and costs its bytes" "$(ten_balance)" "^$((BALR - 100000000 - 5000 * $(wc -c <"$WORK/badref.bin")))\$"
ic "$TEN" set_require_signed_push '("e2e-app", true)' >/dev/null
commit site/c.txt c v3
expect "unbound token, signing required: refused" "$(git -C "$W" push "$PURL" main 2>&1)" 'remote rejected.*requires signed pushes'
OUT=$(signed "$URL" || true)
expect "bound token, signed, signing required: accepted" "$OUT" 'main -> main'
refuse "  ...and not rejected" "$OUT" 'rejected'

section "tokens"
LIST=$(ic "$TEN" list_push_tokens '("e2e-app")')
expect "list shows both tokens, one with its key" "$(echo "$LIST" | grep -c 'id =')" '^2$'
expect "  ...the bound key" "$LIST" 'key = opt "ssh-ed25519 '
# The id of the record that carries a key.
ID=$(echo "$LIST" | awk '/record \{/{id=""; k=0} /id = "/{match($0,/"[0-9a-f]+"/); id=substr($0,RSTART+1,RLENGTH-2)} /key = opt/{k=1} k && id!=""{print id; exit}')
expect "revoke by id" "$(ic "$TEN" revoke_push_token_id "(\"$ID\")")" 'Ok'
commit site/d.txt d v4
expect "revoked token: authentication fails" "$(GIT_TERMINAL_PROMPT=0 signed "$URL")" 'Authentication failed|401'
git -C "$W" reset -q --hard HEAD~1
BOUND=$(ic "$TEN" create_push_token "(\"e2e-app\", null, opt \"$(cat "$KEY.pub")\")" | ok_text)
URL="http://ic:$BOUND@$HOST/e2e-app.git"

if command -v gpg >/dev/null; then
  section "GPG-signed certificate, unbound token"
  # A short GNUPGHOME: the agent's socket path has a length limit.
  export GNUPGHOME
  GNUPGHOME=$(mktemp -d /tmp/g.XXXXXX)
  gpg --batch --quiet --passphrase '' --quick-gen-key "E2E <gpg@local>" ed25519 sign never >/dev/null 2>&1
  GKEY=$(gpg --list-secret-keys --with-colons 2>/dev/null | awk -F: '/^sec/{print $5; exit}')
  ic "$TEN" create_repo '("e2e-gpg")' >/dev/null
  GT=$(ic "$TEN" create_push_token '("e2e-gpg", null, null)' | ok_text)
  GW=$WORK/gw
  git init -q -b main "$GW"
  git -C "$GW" config user.name E2E
  git -C "$GW" config user.email gpg@local
  echo x >"$GW/a"; git -C "$GW" add a; git -C "$GW" commit -qm g
  expect "accepted" "$(GIT_TERMINAL_PROMPT=0 git -C "$GW" -c user.signingkey="$GKEY" push --signed "http://ic:$GT@$HOST/e2e-gpg.git" main 2>&1)" 'new branch'
  gpgconf --kill gpg-agent 2>/dev/null || true
  rm -rf "$GNUPGHOME"
  unset GNUPGHOME
fi

section "a repo with a submodule"
# A submodule's entry names a commit of another repo: no part of the
# push, and no part of a clone. (The push was refused for missing
# objects.)
ic "$TEN" create_repo '("e2e-super")' >/dev/null
ST=$(ic "$TEN" create_push_token '("e2e-super", null, null)' | ok_text)
SW=$WORK/super
git init -q -b main "$SW"
git -C "$SW" config user.name E2E
git -C "$SW" config user.email e2e@local
SUB=$(printf '5b%.0s' $(seq 20))
printf '[submodule "lib"]\n\tpath = vendor/lib\n\turl = https://example.invalid/lib.git\n' >"$SW/.gitmodules"
echo x >"$SW/a"
git -C "$SW" add .gitmodules a
git -C "$SW" update-index --add --cacheinfo "160000,$SUB,vendor/lib"
git -C "$SW" commit -qm 'with a submodule'
OUT=$(GIT_TERMINAL_PROMPT=0 git -C "$SW" push "http://ic:$ST@$HOST/e2e-super.git" main 2>&1 || true)
expect "pushed" "$OUT" 'new branch'
refuse "  ...and not rejected" "$OUT" 'rejected|missing'
git clone -q "http://$HOST/e2e-super.git" "$WORK/super-clone" 2>/dev/null || true
expect "  ...and cloned, the submodule's entry with it" "$(git -C "$WORK/super-clone" ls-tree HEAD vendor/lib 2>&1)" "^160000 commit $SUB"
expect "  ...a clone git finds whole" "$(git -C "$WORK/super-clone" fsck 2>&1; echo "fsck $?")" '^fsck 0$'
# A push names at most 500 refs (crates/git/src/receive.rs MAX_COMMANDS):
# one more is refused where the request is read, before its pack is read
# or anything walked, and charged as a refused request is.
SHEAD=$(git -C "$SW" rev-parse HEAD)
seq 501 | sed "s|.*|create refs/heads/many-& $SHEAD|" | git -C "$SW" update-ref --stdin
OUT=$(GIT_TERMINAL_PROMPT=0 git -C "$SW" push "http://ic:$ST@$HOST/e2e-super.git" 'refs/heads/many-*:refs/heads/many-*' 2>&1 || true)
expect "a push of 501 refs is refused whole" "$(flat "$OUT")" 'the most one push sets or deletes is 500'
refuse "  ...and none of them is set" "$(curl -s "http://$HOST/e2e-super.git/info/refs?service=git-upload-pack" | tr -d '\0')" 'refs/heads/many-'

section "pull requests"
# A request to merge one branch into another (docs/TENANCY.md, "Pull
# requests"): a writer opens it, a writer merges on their own machine and
# pushes, and that push marks it merged. Nothing here writes a ref.
ic "$TEN" create_repo '("e2e-pulls")' >/dev/null
QT=$(ic "$TEN" create_push_token '("e2e-pulls", null, null)' | ok_text)
QURL="http://ic:$QT@$HOST/e2e-pulls.git"
QW=$WORK/pulls
git init -q -b main "$QW"
git -C "$QW" config user.name E2E
git -C "$QW" config user.email e2e@local
echo base >"$QW/a"; git -C "$QW" add a; git -C "$QW" commit -qm base
git -C "$QW" checkout -q -b topic
echo topic >"$QW/b"; git -C "$QW" add b; git -C "$QW" commit -qm topic
git -C "$QW" checkout -q -b other main
echo other >"$QW/c"; git -C "$QW" add c; git -C "$QW" commit -qm other
expect "three branches pushed" "$(GIT_TERMINAL_PROMPT=0 git -C "$QW" push "$QURL" main topic other 2>&1)" 'new branch'
# The id an open_pull answered with.
pull_id() { sed -n 's/.*Ok = \([0-9_]*\) : nat64.*/\1/p' | tr -d _; }
open_pull() { ic "$1" open_pull "(\"e2e-pulls\", \"$2\", \"$3\", \"$4\", \"what it is for\")"; }
expect "a stranger opens none" "$(open_pull "$V1" topic main 'Bring the topic')" 'may not write to repo e2e-pulls'
expect "  ...nor the anonymous principal" "$(open_pull anonymous topic main 'Bring the topic')" 'sign in first|anonymous'
expect "a branch into itself is refused" "$(open_pull "$TEN" topic topic t)" 'same branch'
expect "  ...a branch that is not there" "$(open_pull "$TEN" nope main t)" 'no such branch: nope'
expect "  ...and one the base already holds" "$(open_pull "$TEN" main topic t)" 'nothing to merge'
PULL=$(open_pull "$TEN" topic main 'Bring the topic' | pull_id)
expect "a writer opens one" "$PULL" '^1$'
expect "  ...once for a pair of branches" "$(open_pull "$TEN" topic main again)" 'pull request 1 already asks'
PULL2=$(open_pull "$TEN" other main 'Bring the other' | pull_id)
expect "  ...and another for another head" "$PULL2" '^2$'
LISTED=$(curl -s "http://$HOST/api/e2e-pulls/pulls")
expect "the API lists both, newest first" "$LISTED" '"pulls":\[\{"id":2,.*"total":2'
expect "  ...with the request's branches and title" "$LISTED" '"head":"topic","base":"main","title":"Bring the topic"'
ONE=$(curl -s "http://$HOST/api/e2e-pulls/pull/$PULL")
expect "one request names its tips, and the base does not hold the head" "$ONE" "\"head_tip\":\"$(git -C "$QW" rev-parse topic)\".*\"head_in_base\":false"
expect "the query agrees" "$(flat "$(ic anonymous get_pull "(\"e2e-pulls\", $PULL : nat64)" --query)")" 'state = variant \{ Open \}'
# A push to main that does not bring the topic leaves it open; the merge does not.
git -C "$QW" checkout -q main
echo more >"$QW/d"; git -C "$QW" add d; git -C "$QW" commit -qm more
GIT_TERMINAL_PROMPT=0 git -C "$QW" push -q "$QURL" main 2>/dev/null || true
expect "a push without the head leaves it open" "$(curl -s "http://$HOST/api/e2e-pulls/pull/$PULL")" '"state":"open"'
git -C "$QW" merge -q --no-ff -m 'merge topic' topic
expect "the merge is pushed" "$(GIT_TERMINAL_PROMPT=0 git -C "$QW" push "$QURL" main 2>&1)" 'main -> main'
MERGED=$(curl -s "http://$HOST/api/e2e-pulls/pull/$PULL")
expect "  ...and marks the request merged, at main's tip" "$MERGED" "\"state\":\"merged\",\"merged\":\\{\"commit\":\"$(git -C "$QW" rev-parse main)\",\"head\":\"$(git -C "$QW" rev-parse topic)\""
expect "  ...the other stays open" "$(curl -s "http://$HOST/api/e2e-pulls/pulls")" '"total":1'
expect "a stranger closes none" "$(ic "$V1" close_pull "(\"e2e-pulls\", $PULL2 : nat64)")" 'may not write to repo e2e-pulls'
expect "a writer closes the other" "$(ic "$TEN" close_pull "(\"e2e-pulls\", $PULL2 : nat64)")" 'Ok'
expect "  ...once" "$(ic "$TEN" close_pull "(\"e2e-pulls\", $PULL2 : nat64)")" 'pull request 2 is not open'
expect "  ...and both are among the finished" "$(curl -s "http://$HOST/api/e2e-pulls/pulls?state=done")" '"state":"closed".*"state":"merged".*"total":2'

section "large uploads"
# A history too large for one push (crates/git/src/upload.rs; docs/TENANCY.md,
# "Large histories"): its objects in batches, an object larger than a
# request in parts, the tip shown whole in steps and staged, and then a
# push of nothing, with every check a push has.
ic "$TEN" create_repo '("e2e-big")' >/dev/null
LT=$(ic "$TEN" create_push_token '("e2e-big", null, null)' | ok_text)
LURL="http://ic:$LT@$HOST/e2e-big.git"
LW=$WORK/big
git init -q -b main "$LW"
git -C "$LW" config user.name E2E
git -C "$LW" config user.email e2e@local
head -c 3000000 /dev/urandom >"$LW/big.bin"
for i in $(seq 1 300); do echo "file $i" >"$LW/f$i.txt"; done
git -C "$LW" add -A; git -C "$LW" commit -qm one
echo two >>"$LW/f1.txt"; git -C "$LW" commit -qam two
LTIP=$(git -C "$LW" rev-parse main)
LN=$(git -C "$LW" rev-list --objects main | wc -l | tr -d ' ')
expect "a plain push of a 3 MB file is too large for one request" "$(GIT_TERMINAL_PROMPT=0 git -C "$LW" push "$LURL" main 2>&1 || echo refused)" 'refused'
BAL0=$(ten_balance)
UP=$(cd "$ROOT" && node tools/ic-upload.mjs "$LURL" main --dir "$LW" --no-push 2>&1)
expect "the tool sends what the canister lacks" "$UP" " $LN to send"
expect "  ...all of it, the large file in parts" "$UP" "$LN/$LN objects"
expect "  ...and stages the tip" "$UP" 'staged in [0-9]+ step'
advertised() { curl -s "$1/info/refs?service=git-receive-pack" | tr -d '\0'; }
expect "  ...offered to the writers as a have" "$(advertised "$LURL")" "$LTIP .have"
expect "  ...and to nobody else" "$(curl -s -o /dev/null -w '%{http_code}' "http://$HOST/e2e-big.git/info/refs?service=git-receive-pack")" '^401$'
refuse "  ...nor in what a clone is offered" "$(curl -s "http://$HOST/e2e-big.git/info/refs?service=git-upload-pack" | tr -d '\0')" '\.have'
expect "the push sends nothing and moves the branch" "$(flat "$(GIT_TERMINAL_PROMPT=0 git -C "$LW" push --progress "$LURL" main 2>&1)")" 'Total 0 .*new branch'
refuse "  ...and the tip is staged no more" "$(advertised "$LURL")" '\.have'
git clone -q "http://$HOST/e2e-big.git" "$WORK/big-clone" 2>/dev/null
expect "a clone is the history" "$(git -C "$WORK/big-clone" rev-parse HEAD)" "^$LTIP\$"
expect "  ...git finds it whole" "$(git -C "$WORK/big-clone" fsck 2>&1; echo "fsck $?")" '^fsck 0$'
expect "  ...the large file with it" "$(cmp "$LW/big.bin" "$WORK/big-clone/big.bin" && echo same)" '^same$'
expect "the owner paid for it" "$([ "$(ten_balance)" -lt "$BAL0" ] && echo paid)" 'paid'
echo three >>"$LW/f2.txt"; git -C "$LW" commit -qam three
UP2=$(cd "$ROOT" && node tools/ic-upload.mjs "$LURL" main --dir "$LW" 2>&1)
expect "on top of it: only what the commit adds is sent" "$UP2" ' 3 to send'
expect "  ...and the tool pushes it, the commit it staged" "$UP2" "\\.\\.$(git -C "$LW" rev-parse --short main) +$(git -C "$LW" rev-parse main) -> main"
expect "again: the canister has the tip, and nothing is sent" "$(flat "$(cd "$ROOT" && node tools/ic-upload.mjs "$LURL" main --dir "$LW" 2>&1)")" 'has the tip already.*up-to-date'
LB=$(ic "$TEN" create_push_token "(\"e2e-big\", null, opt \"$(cat "$KEY.pub")\")" | ok_text)
echo four >>"$LW/f3.txt"; git -C "$LW" commit -qam four
expect "a token bound to a key uploads nothing: uploads carry no signed commands" "$(cd "$ROOT" && node tools/ic-upload.mjs "http://ic:$LB@$HOST/e2e-big.git" main --dir "$LW" 2>&1)" 'bound to the SSH key'

section "a commit with two readings"
# A parent line after the author is no parent to git, which reads only the
# ones right after the tree; a reader that took it would see another
# history in the commit (crates/types/src/commit.rs). git itself sends
# such a commit (hash-object --literally makes it), and no push brings it.
SUPER_TIP=$(git -C "$SW" rev-parse HEAD)
LATE=$(printf 'tree %s\nparent %s\nauthor E2E <e2e@local> 0 +0000\ncommitter E2E <e2e@local> 0 +0000\nparent %s\n\nlate parent\n' \
  "$(git -C "$SW" rev-parse 'HEAD^{tree}')" "$SUPER_TIP" "$SUPER_TIP" | git -C "$SW" hash-object -t commit -w --literally --stdin)
OUT=$(GIT_TERMINAL_PROMPT=0 git -C "$SW" push "http://ic:$ST@$HOST/e2e-super.git" "${LATE}:refs/heads/main" 2>&1 || true)
expect "a commit with a parent line after its author is refused" "$OUT" 'parent out of its place'
expect "  ...and the branch stays" "$(git ls-remote "http://$HOST/e2e-super.git" refs/heads/main | cut -f1)" "^$SUPER_TIP\$"

section "a site whose tree doubles"
# Forty trees, each naming the one below at two paths, are 2^40
# directories to a walk that follows paths (crates/git/src/tree_walk.rs).
# The site is past the walk's bounds and has no entries, as a site past
# its cap has none: the raw host serves it and the verifying gateway
# refuses it. It stays in the store for every upgrade below, whose
# rebuild walked it until it trapped.
ic "$TEN" create_repo '("e2e-doubled")' >/dev/null
DT=$(ic "$TEN" create_push_token '("e2e-doubled", null, null)' | ok_text)
DW=$WORK/doubled
git init -q -b main "$DW"
DTREE=$(git -C "$DW" mktree </dev/null)
for _ in $(seq 40); do
  DTREE=$(printf '040000 tree %s\ta\n040000 tree %s\tb\n' "$DTREE" "$DTREE" | git -C "$DW" mktree)
done
DIDX=$(printf '<h1>doubled</h1>\n' | git -C "$DW" hash-object -w --stdin)
DROOT=$(printf '100644 blob %s\tindex.html\n040000 tree %s\td\n' "$DIDX" "$DTREE" | git -C "$DW" mktree)
git -C "$DW" update-ref refs/heads/main "$(git -C "$DW" -c user.name=E2E -c user.email=e2e@local commit-tree "$DROOT" -m doubled)"
OUT=$(GIT_TERMINAL_PROMPT=0 git -C "$DW" push "http://ic:$DT@$HOST/e2e-doubled.git" main 2>&1 || true)
expect "pushed" "$OUT" 'new branch'
expect "  ...served as a site" "$(ic "$TEN" set_site '("e2e-doubled", "")')" 'Ok'
expect "  ...at the raw host" "$(curl -s "http://$HOST/site/e2e-doubled/")" '<h1>doubled</h1>'
expect "  ...and refused at the verifying gateway, which has no entry for it" "$(curl -s -o /dev/null -w '%{http_code}' "http://$G.localhost:$PORT/site/e2e-doubled/")" '^5[0-9][0-9]$'

section "a history replaced"
# The deploy branch moves forward only, by a push. Its owner can set it
# to a commit that does not descend from it (reset_history), and the
# commits only the old branch reached are withdrawn: given to no one by
# any id, and taken in no push (crates/git/src/reset.rs).
ic "$TEN" create_repo '("e2e-reset")' >/dev/null
RT=$(ic "$TEN" create_push_token '("e2e-reset", null, null)' | ok_text)
RURL="http://ic:$RT@$HOST/e2e-reset.git"
RW=$WORK/reset
git init -q -b main "$RW"
git -C "$RW" config user.name E2E
git -C "$RW" config user.email e2e@local
echo one >"$RW/f"; git -C "$RW" add f; git -C "$RW" commit -qm one
echo two >"$RW/f"; git -C "$RW" commit -qam two
ROLD1=$(git -C "$RW" rev-parse HEAD~1)
ROLD2=$(git -C "$RW" rev-parse HEAD)
expect "pushed, two commits" "$(GIT_TERMINAL_PROMPT=0 git -C "$RW" push "$RURL" main 2>&1 || true)" 'new branch'
git -C "$RW" checkout -q --orphan fresh
git -C "$RW" rm -q -f f
echo 'new terms' >"$RW/LICENSE"; git -C "$RW" add LICENSE; git -C "$RW" commit -qm 'a new start'
RNEW=$(git -C "$RW" rev-parse HEAD)
expect "an unrelated root is refused on the deploy branch" "$(GIT_TERMINAL_PROMPT=0 git -C "$RW" push --force "$RURL" fresh:main 2>&1 || true)" 'non-fast-forward'
expect "  ...and taken on another" "$(GIT_TERMINAL_PROMPT=0 git -C "$RW" push "$RURL" fresh 2>&1 || true)" 'new branch'
expect "the old commit is read by its id" "$(ic anonymous get_object "(\"$ROLD2\")" --query)" 'opt blob'
expect "a stranger resets nothing" "$(ic "$V2" reset_history "(\"e2e-reset\", \"$RNEW\")")" 'has no part in a repo named e2e-reset'
expect "nor does an operator, of a repo with an owner" "$(ic "$OP" reset_history "(\"e2e-reset\", \"$RNEW\")")" 'does not own repo e2e-reset: its history is its owner'
expect "nor anyone at the git canister itself" "$(call "$TEN" git reset_history "(record { repo = \"e2e-reset\"; commit = blob \"\\00\" })")" 'only the authority may call this'
expect "a commit of another repo is not this one's" "$(ic "$TEN" reset_history "(\"e2e-reset\", \"$SHEAD\")")" 'is not a commit of e2e-reset'
expect "the owner replaces the history: two commits withdrawn" "$(ic "$TEN" reset_history "(\"e2e-reset\", \"$RNEW\")")" 'Ok = 2 '
expect "  ...asked again, it is made already" "$(ic "$TEN" reset_history "(\"e2e-reset\", \"$RNEW\")")" 'Ok = 0 '
expect "  ...the branch is at the new root" "$(curl -s "http://$HOST/api/e2e-reset/refs")" "refs/heads/main\",\"oid\":\"$RNEW\""
for old in "$ROLD1" "$ROLD2"; do
  expect "  ...an old commit is given to no one by its id" "$(ic anonymous get_object "(\"$old\")" --query)" '^\(null\)$'
  expect "  ...nor at /api" "$(curl -s -o /dev/null -w '%{http_code}' "http://$HOST/api/e2e-reset/commit/$old")" '^404$'
done
git clone -q "http://$HOST/e2e-reset.git" "$WORK/reset-clone" 2>/dev/null || true
expect "  ...a clone is the new history alone" "$(git -C "$WORK/reset-clone" log --format=%H --all | sort -u | tr '\n' ' ')" "^$RNEW $"
expect "  ...and git finds it whole" "$(git -C "$WORK/reset-clone" fsck 2>&1; echo "fsck $?")" '^fsck 0$'
git init -q "$WORK/reset-want"
refuse "  ...an old commit is not fetched by its id" "$(git -C "$WORK/reset-want" fetch "http://$HOST/e2e-reset.git" "$ROLD2" 2>&1; echo "fetch $?")" '^fetch 0$'
OUT=$(GIT_TERMINAL_PROMPT=0 git -C "$RW" push "$RURL" main:back 2>&1 || true)
expect "  ...the old history pushed again is refused" "$(flat "$OUT")" 'remote rejected.*(was withdrawn|missing objects)'
OUT=$(GIT_TERMINAL_PROMPT=0 git -C "$RW" push "http://ic:$ST@$HOST/e2e-super.git" main:back 2>&1 || true)
expect "  ...under another repo too" "$(flat "$OUT")" 'remote rejected.*(was withdrawn|missing objects)'
echo more >>"$RW/LICENSE"; git -C "$RW" commit -qam 'on the new start'
expect "  ...and the branch goes on from the new root" "$(GIT_TERMINAL_PROMPT=0 git -C "$RW" push "$RURL" fresh:main 2>&1 || true)" 'fresh -> main'
ic "$TEN" create_repo '("e2e-reset-voted")' >/dev/null
expect "a repo that requires votes is not reset" "$(ic "$TEN" set_required_votes '("e2e-reset-voted", 1 : nat32)' >/dev/null; ic "$TEN" reset_history "(\"e2e-reset-voted\", \"$RNEW\")")" 'requires votes on its commits'

section "operator guard"
expect "tenant: evm_set_config refused" "$(ic "$TEN" evm_set_config '("x", "dfx_test_key", 11155111 : nat64, vec {})')" 'is not an operator'
expect "tenant: evm_set_fee_fallback refused" "$(ic "$TEN" evm_set_fee_fallback '(opt record { max_fee_gwei = 50 : nat64; tip_gwei = 2 : nat64 })')" 'is not an operator'
expect "tenant: sol_send refused" "$(ic "$TEN" sol_send '("x", 1 : nat64)')" 'is not an operator'
expect "tenant: restream_objects refused" "$(ic "$TEN" restream_objects '(null)')" 'is not an operator'
# Only a push moves a ref (docs/TENANCY.md): the seeding calls that wrote
# objects and refs by hand are gone, an operator's included.
expect "no call moves a ref by hand, an operator's included" "$(ic "$OP" set_ref "(\"e2e-app\", \"refs/heads/x\", \"$(printf '0%.0s' $(seq 40))\")")" 'takes no such call|has no update method'
expect "  ...nor writes an object" "$(ic "$OP" put_object '("blob", blob "x")')" 'takes no such call|has no update method'
# The build spike's bench compiles, links and runs what the caller sends,
# on the canister's cycles with no one charged. A release is built without
# it (the authority's `bench` feature), and so is this run's module: an
# operator has no such call either.
for m in run_wat compile_wat compile_job_start compile_distributed; do
  expect "no call of the bench, an operator's included: $m" "$(ic "$OP" "$m" '("(module)")')" 'takes no such call|has no update method'
done
refuse "operator: evm_reset_nonce passes the guard" "$(ic "$OP" evm_reset_nonce)" 'rror|not an operator'
# The change itself: a controller that is not on the allowlist is an operator
# here too (these calls used to check the allowlist alone). $OP is both, so
# make the tenant a controller for one call.
(cd "$WORK" && dfx canister update-settings "$AUTH" --add-controller "$T" --identity "$OP" >/dev/null)
refuse "controller not on the allowlist: evm_reset_nonce passes the guard" "$(ic "$TEN" evm_reset_nonce)" 'rror|not an operator'
# Billing follows the same rule: the tenant's repo is exempt while it is a
# controller, and pays again once it is not.
expect "  ...and its repo is exempt from charges" "$(ic "$OP" get_repo_info '("e2e-app")')" 'exempt = true'
(cd "$WORK" && dfx canister update-settings "$AUTH" --remove-controller "$T" --identity "$OP" >/dev/null)
expect "  ...and refused again once it is not a controller" "$(ic "$TEN" evm_reset_nonce)" 'is not an operator'
expect "  ...and its repo pays again" "$(ic "$OP" get_repo_info '("e2e-app")')" 'exempt = false'

section "ingress filter"
# What the canister refuses before it pays for the message
# (ic_git_common::ingress): the refusals below are the filter's own.
expect "the anonymous principal: a tenant's call is refused" "$(ic anonymous create_repo '("e2e-anon")')" 'sign in first: the anonymous principal cannot call create_repo'
expect "a tenant: an argument larger than any real one is refused" "$(ic "$TEN" create_repo "(\"$(head -c 20000 /dev/zero | tr '\0' a)\")")" 'create_repo: the argument is [0-9]+ bytes, and a call of it carries at most 16384'
refuse "  ...an operator's is not" "$(ic "$OP" sol_send "(\"$(head -c 20000 /dev/zero | tr '\0' a)\", 1 : nat64)")" 'carries at most'
# A tenant's call is taken from a caller it could be for: a voter of
# another repo has no part in this one, and no account to create with.
expect "a stranger to a repo: a call on it is refused" "$(ic "$V2" set_site '("e2e-super", "")')" 'set_site: .* has no part in a repo named e2e-super'
expect "  ...and a push token for it" "$(ic "$V2" create_push_token '("e2e-super", null, null)')" 'may not write to repo e2e-super'
expect "an account that does not cover a repo creates none" "$(ic "$V2" create_repo '("e2e-unpaid")')" 'does not cover the creation fee'
expect "a query sent as an update carries a query's argument" "$(ic anonymous get_repo_info "(\"$(head -c 2000 /dev/zero | tr '\0' a)\")" --update)" 'get_repo_info: the argument is [0-9]+ bytes, and a call of it carries at most 1024'
expect "attached cycles are no signed message's to deposit" "$(ic "$TEN" deposit)" 'deposit: a signed message carries no cycles'
expect "a query sent as an update is taken" "$(ic anonymous get_pricing --update)" 'push_base'
# A read of more than one record is a query and no update: run on every
# replica, the canister would pay for it, for anyone.
expect "a list sent as an update is refused, from anyone" "$(ic anonymous list_repos --update)" 'is not an operator'
expect "  ...a tenant's too" "$(ic "$TEN" my_repos "(principal \"$T\")" --update)" 'is not an operator'
expect "  ...and an HTTP request" "$(ic anonymous http_request '(record { url = "/api/repos"; method = "GET"; body = blob ""; headers = vec {} })' --update)" 'is not an operator'
expect "  ...an operator's is taken" "$(ic "$OP" list_repos --update)" 'vec'
expect "  ...and as a query it is anyone's" "$(ic anonymous list_repos)" 'vec'
expect "a method the canister has not is refused" "$(cd "$WORK" && dfx canister call git no_such_call --identity "$TEN" 2>&1)" 'no such call|has no .*method'
# A push comes through the gateway unsigned, so its token is read here:
# without one the message is not taken, and with one a body of the
# largest size is, its pack left unread.
# The gateway answers a message the canister did not take with a page of
# its own and an error status, not the canister's 401: git never gets
# this far without a token, having been asked for one at info/refs.
expect "a push without a token is not taken" "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary x "http://$HOST/e2e-app.git/git-receive-pack")" '^[45][0-9][0-9]$'
expect "  ...the reason is the caller's to read, sent directly" "$(ic "$TEN" http_request_update '(record { method = "POST"; url = "/e2e-app.git/git-receive-pack"; headers = vec {}; body = blob "x" })')" 'http_request_update: push token required'
expect "  ...nor anything that is not a push" "$(ic "$TEN" http_request_update '(record { method = "GET"; url = "/api/repos"; headers = vec {}; body = blob "" })')" 'only a push comes here'
ITOK=$(ic "$TEN" create_push_token '("e2e-app", null, null)' | ok_text)
head -c 1900000 /dev/urandom >"$WORK/junk.bin"
expect "a push of 1.9 MB with a token is taken, and read" "$(curl -s -u "ic:$ITOK" --data-binary "@$WORK/junk.bin" "http://$HOST/e2e-app.git/git-receive-pack" | tr -d '\0' | head -c 300)" 'unpack '
ic "$TEN" revoke_push_token "(\"$ITOK\")" >/dev/null
expect "  ...and not once the token is revoked" "$(curl -s -o /dev/null -w '%{http_code}' -u "ic:$ITOK" --data-binary "@$WORK/junk.bin" "http://$HOST/e2e-app.git/git-receive-pack")" '^[45][0-9][0-9]$'
# Nor without its payer's balance to pay for it (audit item 5): the git
# canister holds what each owner's balance covers, and takes in no push
# the cover does not pay for, nor reads its pack. The prices move the
# tenant's cover here. The git canister hears of a new table from the
# authority's timer, a moment after it is set, so each check waits for it.
# A table must allow an hour's push fees of at least the largest push at
# its prices (audit item 7), which at these is far past the default, so
# the allowance is lifted out of the way; a table without it, as the
# ones further on, keeps the default again.
price() { ic "$OP" set_pricing "(record { create_repo = 1000000000 : nat64; push_base = $1 : nat64; push_per_byte = $2 : nat64; rent_per_byte_year = 5000 : nat64; evm_action = 50000000000 : nat64; ic_deploy = 5000000000 : nat64; push_fees_per_hour = opt (18446744073709551615 : nat64) })" >/dev/null; }
# waited TRIES CMD PATTERN: CMD's output once it matches PATTERN, or its last.
waited() { local out; for _ in $(seq 1 "$1"); do out=$(eval "$2"); printf '%s' "$out" | grep -qE -- "$3" && break; sleep 1; done; printf '%s' "$out"; }
CTOK=$(ic "$TEN" create_push_token '("e2e-app", null, null)' | ok_text)
CAUTH=$(printf 'ic:%s' "$CTOK" | base64 | tr -d '\n')
BAL=$(ten_balance)
# A byte at a thousandth of the balance: it pays for a push of under a
# thousand bytes. Nothing it refuses is charged; what it takes in is,
# for its bytes at least.
price 100000000 $((BAL / 1000))
BIG="curl -s -o /dev/null -w '%{http_code}' -u 'ic:$CTOK' --data-binary '@$WORK/junk.bin' 'http://$HOST/e2e-app.git/git-receive-pack'"
expect "a push its payer's balance does not cover is not taken" "$(waited 20 "$BIG" '^[45][0-9][0-9]$')" '^[45][0-9][0-9]$'
expect "  ...the reason is the caller's to read, sent directly" "$(ic "$TEN" http_request_update "(record { method = \"POST\"; url = \"/e2e-app.git/git-receive-pack\"; headers = vec { record { \"authorization\"; \"Basic $CAUTH\" } }; body = blob \"$(head -c 2000 /dev/zero | tr '\0' a)\" })")" 'insufficient balance for push: 2000 bytes cost [0-9]+ cycles, and the balance of .* covers'
expect "  ...and nothing was charged" "$(ten_balance)" "^$BAL\$"
expect "  ...a push it covers is taken, and read" "$(head -c 30 /dev/zero | tr '\0' x | curl -s -u "ic:$CTOK" --data-binary @- "http://$HOST/e2e-app.git/git-receive-pack" | tr -d '\0' | head -c 300)" 'unpack '
expect "  ...and, refused, is charged for its bytes" "$(ten_balance)" "^$((BAL - 100000000 - 30 * (BAL / 1000)))\$"
# A base fee past the balance: no push at all, and git is told why.
price $((BAL * 2)) 1
ADV="curl -s -w ' %{http_code}' -u 'ic:$CTOK' 'http://$HOST/e2e-app.git/info/refs?service=git-receive-pack'"
expect "a repo whose payer covers no push says so at the advertisement" "$(flat "$(waited 20 "$ADV" ' 403$')")" 'insufficient balance for push: a push costs at least [0-9]+ cycles.* 403$'
expect "  ...where git shows it" "$(git -C "$W" push "http://ic:$CTOK@$HOST/e2e-app.git" main 2>&1)" 'remote: insufficient balance for push'
price 100000000 5000
expect "the prices back: the push of 1.9 MB is taken again" "$(waited 20 "curl -s -u 'ic:$CTOK' --data-binary '@$WORK/junk.bin' 'http://$HOST/e2e-app.git/git-receive-pack' | tr -d '\\0' | head -c 300" 'unpack ')" 'unpack '
# A pack that asks for more reading than a message holds: a 64 KiB blob,
# and a delta copying it 1023 times into one object of 64 MiB, in a
# request of 66 KB. Measured, building it takes every one of a message's
# 40 billion instructions; until 2026-11 the read ran out of them, the
# message trapped, and its charge was undone with it. The repo takes
# unsigned pushes for it, and its commands alone (no pack) say when.
python3 - "$WORK/bomb.bin" "$WORK/nopack.bin" <<'PY'
import hashlib, random, struct, sys, zlib
def hdr(t, size):
    b = []; c = (t << 4) | (size & 15); size >>= 4
    while size:
        b.append(c | 0x80); c = size & 0x7F; size >>= 7
    return bytes(b + [c])
def varint(n):
    o = []
    while True:
        b = n & 0x7F; n >>= 7
        if not n:
            return bytes(o + [b])
        o.append(b | 0x80)
base = random.Random(1).randbytes(65536)
oid = hashlib.sha1(b"blob 65536\0" + base).digest()
delta = varint(len(base)) + varint(1 + 1023 * 65536) + b"\x01\x2a" + b"\x80" * 1023
body = b"PACK" + struct.pack(">II", 2, 2) + hdr(3, len(base)) + zlib.compress(base, 1) + hdr(7, len(delta)) + oid + zlib.compress(delta, 9)
line = b"%s %s refs/heads/bomb\0 report-status\n" % (b"0" * 40, oid.hex().encode())
open(sys.argv[1], "wb").write(b"%04x" % (len(line) + 4) + line + b"0000" + body + hashlib.sha1(body).digest())
probe = b"%s %s refs/heads/probe\0 report-status\n" % (b"0" * 40, oid.hex().encode())
open(sys.argv[2], "wb").write(b"%04x" % (len(probe) + 4) + probe + b"0000")
PY
NOPACK="curl -s -u 'ic:$CTOK' --data-binary '@$WORK/nopack.bin' 'http://$HOST/e2e-app.git/git-receive-pack' | tr -d '\\0'"
ic "$TEN" set_require_signed_push '("e2e-app", false)' >/dev/null
expect "unsigned pushes again, for a pack read in full" "$(waited 20 "$NOPACK" 'unpack ok')" 'unpack ok'
BAL=$(ten_balance)
expect "a pack whose read would outrun the message is stopped, not trapped" "$(curl -s -m 300 -u "ic:$CTOK" --data-binary @"$WORK/bomb.bin" "http://$HOST/e2e-app.git/git-receive-pack" | tr -d '\0' | tr '\n' ' ' | head -c 300)" 'unpack the push takes more than [0-9]+ instructions to read and check.*push it in parts'
expect "  ...and charged for its read, not its bytes" "$(PAID=$((BAL - $(ten_balance))); [ "$PAID" -gt 20000000000 ] && [ "$PAID" -lt 40000000000 ] && echo "paid $PAID")" '^paid '
refuse "  ...and nothing of it is stored" "$(git ls-remote "http://$HOST/e2e-app.git" 2>&1)" 'refs/heads/(bomb|probe)'
# A blob whose zlib stream starts with a copy from before the start of
# the output (audit item 6): the inflate here reads those bytes as zeros,
# and zlib, and so git, refuses the stream ("invalid distance too far
# back"). Until 2026-11 a whole entry was stored with the stream as it
# came, so its oid was taken and every clone of a repo that held it
# failed in git, for good. Now every object is stored with a stream
# deflated here.
# The commit's oid and the blob's.
ZLIB=$(python3 - "$WORK/zlib.pack" "$WORK/zlib.bin" <<'PY'
import hashlib, struct, sys, zlib
def hdr(t, size):
    b = []; c = (t << 4) | (size & 15); size >>= 4
    while size:
        b.append(c | 0x80); c = size & 0x7F; size >>= 7
    return bytes(b + [c])
def obj(kind, data):
    return hashlib.sha1(b"%s %d\0" % (kind, len(data)) + data).digest()
blob = b"\0\0\0hello"
# A copy of three bytes from one back, then "hello", in a fixed block.
sent = bytes.fromhex("780103828cd49c9c7c00062f0215")
tree = b"100644 f\0" + obj(b"blob", blob)
commit = b"tree %s\nauthor e2e <e2e@localhost> 1 +0000\ncommitter e2e <e2e@localhost> 1 +0000\n\nzlib\n" % obj(b"tree", tree).hex().encode()
body = b"PACK" + struct.pack(">II", 2, 3) + hdr(1, len(commit)) + zlib.compress(commit) + hdr(2, len(tree)) + zlib.compress(tree) + hdr(3, len(blob)) + sent
pack = body + hashlib.sha1(body).digest()
open(sys.argv[1], "wb").write(pack)
line = b"%s %s refs/heads/zlib\0 report-status\n" % (b"0" * 40, obj(b"commit", commit).hex().encode())
open(sys.argv[2], "wb").write(b"%04x" % (len(line) + 4) + line + b"0000" + pack)
print(obj(b"commit", commit).hex(), obj(b"blob", blob).hex())
PY
)
git init -q --bare "$WORK/zlib-check"
expect "a stream git refuses, as git reads it" "$(git -C "$WORK/zlib-check" index-pack --stdin <"$WORK/zlib.pack" 2>&1)" 'invalid distance too far back'
expect "  ...pushed, is taken" "$(curl -s -u "ic:$CTOK" --data-binary @"$WORK/zlib.bin" "http://$HOST/e2e-app.git/git-receive-pack" | tr -d '\0' | tr '\n' ' ')" 'unpack ok.*ok refs/heads/zlib'
expect "  ...and cloned by git, whole" "$(flat "$(git clone -q -b zlib "http://$HOST/e2e-app.git" "$WORK/zlib-clone" 2>&1; git -C "$WORK/zlib-clone" fsck --strict 2>&1; git -C "$WORK/zlib-clone" rev-parse HEAD; git -C "$WORK/zlib-clone" hash-object f)")" "^$ZLIB\$"
RESTREAMED=$(flat "$(ic "$OP" restream_objects '(null)')")
expect "the walk of the store finds no stream git refuses" "$RESTREAMED" 'restreamed = vec \{\}'
expect "  ...nor one it cannot read" "$RESTREAMED" 'unreadable = vec \{\}'
expect "  ...nor one too large to read" "$RESTREAMED" 'too_large = vec \{\}'
expect "  ...in one page" "$RESTREAMED" 'next = null'
ic "$TEN" set_require_signed_push '("e2e-app", true)' >/dev/null
expect "signed pushes required again" "$(waited 20 "$NOPACK" 'requires signed pushes')" 'requires signed pushes'
ic "$TEN" revoke_push_token "(\"$CTOK\")" >/dev/null

section "approval-gated site"
SITE="http://$HOST/site/e2e-app/"
# "<status> <commit>" of a site's root: the X-Ic-Git-Commit header names it.
served_at() {
  curl -s -D "$WORK/h" -o "$WORK/b" "$1" -w '%{http_code} ' || true
  tr -d '\r' <"$WORK/h" | grep -i '^x-ic-git-commit:' | cut -d' ' -f2 || true
}
served() { served_at "$SITE"; }
ic "$TEN" set_site '("e2e-app", "site")' >/dev/null
TIP=$(git -C "$W" rev-parse HEAD)
expect "served at the tip without votes" "$(served)" "^200 $TIP"

# The IC's verifying gateway, the non-raw host, passes a response only
# with the subnet's certificate over it (crates/git/src/certify.rs): every
# URL of a site carries one, and so do the index and the canister's 404.
# Nothing is declared uncertified, which would pass anything at that path
# at every host, a site's own domains included: the API and the git
# protocol, which are certified nowhere, are refused there and read at the
# raw host.
NHOST="$G.localhost:$PORT"
nserved() { served_at "http://$NHOST/site/e2e-app/"; }
at_gateway() { flat "$(curl -s -w ' %{http_code}' "http://$NHOST$1")"; }
expect "the verifying gateway serves the site, certified" "$(nserved)" "^200 $TIP"
expect "  ...a file of it" "$(at_gateway /site/e2e-app/b.txt)" '^b +200$'
expect "  ...and HEAD, which is the same answer" "$(curl -s -I -o /dev/null -w '%{http_code}' "http://$NHOST/site/e2e-app/")" '^200$'
expect "  ...its miss" "$(at_gateway /site/e2e-app/nope)" '^not found in site bundle +404$'
expect "  ...a slash after a file is a miss" "$(at_gateway /site/e2e-app/b.txt/)" '^not found in site bundle +404$'
expect "  ...a repo with no site" "$(at_gateway /site/nope/)" '^no site configured for repo +404$'
# Every answer of the /site family at the canister's host is sandboxed:
# the sites share the host's origin, and the sandbox gives each page one
# of its own (crates/git/src/site.rs, SITE_SANDBOX). The verifying
# gateway checks the header with the rest of the answer.
csp_at() { curl -s -D - -o /dev/null "$1" | tr -d '\r' | sed -n 's/^[Cc]ontent-[Ss]ecurity-[Pp]olicy: //p'; }
SANDBOX='^sandbox allow-scripts allow-forms allow-modals allow-popups allow-popups-to-escape-sandbox allow-downloads$'
expect "a site page at the canister host is sandboxed, through the verifying gateway" "$(csp_at "http://$NHOST/site/e2e-app/")" "$SANDBOX"
expect "  ...its miss" "$(csp_at "http://$NHOST/site/e2e-app/nope")" "$SANDBOX"
expect "  ...a repo with no site" "$(csp_at "http://$NHOST/site/nope/")" "$SANDBOX"
expect "  ...and at the raw host" "$(csp_at "http://$HOST/site/e2e-app/")" "$SANDBOX"
# Without the slash, a site's address is a redirect to its root, never the
# root itself: that URL's directory is every site's (docs/TENANCY.md,
# "Custom domains"). Certified as a redirect, so the query is dropped.
redirect_at() { curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "$1" || true; }
expect "without the slash: a redirect to the site's root" "$(redirect_at "http://$HOST/site/e2e-app?x=1")" "^308 http://$HOST/site/e2e-app/\$"
expect "  ...certified: the verifying gateway passes it" "$(redirect_at "http://$NHOST/site/e2e-app")" "^308 http://$NHOST/site/e2e-app/\$"
expect "  ...a repo with no site is still a miss" "$(at_gateway /site/nope)" '^no site configured for repo +404$'
expect "  ...the canister's index, certified" "$(at_gateway /)" '^ic-git .*e2e-app.* 200$'
expect "  ...and its 404" "$(at_gateway /nope)" '^not found +404$'
expect "  ...the API, certified nowhere, is refused there" "$(curl -s -o /dev/null -w '%{http_code}' "http://$NHOST/api/repos")" '^5[0-9][0-9]$'
expect "  ...and served at the raw host" "$(flat "$(curl -s -w ' %{http_code}' "http://$HOST/api/repos")")" 'e2e-app.* 200$'
expect "  ...a clone over the verifying gateway fails" "$(GIT_TERMINAL_PROMPT=0 git clone -q "http://$NHOST/e2e-app.git" "$WORK/nclone" >/dev/null 2>&1 && echo cloned || echo refused)" '^refused$'
# The diff of the tip (crates/git/src/diff.rs) is against its parent and
# names the files git names (exact renames by their new path, as here).
DIFF=$(curl -s "http://$HOST/api/e2e-app/diff/$TIP")
expect "the API's diff of the tip is against its parent" "$DIFF" "\"base\":\"$(git -C "$W" rev-parse "$TIP~1")\""
expect "  ...and names the files git names" "$(echo "$DIFF" | grep -o '"path":"[^"]*"' | sed 's/"path":"\(.*\)"/\1/' | sort | tr '\n' ' ')" "^$(git -C "$W" diff-tree -r -M100% --no-commit-id --name-only "$TIP" | sort | tr '\n' ' ')\$"
# Where the tip and its parent part (crates/git/src/graph.rs): at the
# parent, the tip one commit ahead of it.
PARENT=$(git -C "$W" rev-parse "$TIP~1")
expect "the API compares the tip with its parent: the merge base, one commit ahead" "$(curl -s "http://$HOST/api/e2e-app/compare/$TIP?base=$PARENT")" "\"merge_base\":\"$PARENT\",\"ahead\":1,\"behind\":0"

section "custom domains"
# docs/TENANCY.md, "Custom domains": a site at its own domain, which is
# the whole origin there; the boundary nodes read /.well-known/ic-domains.
# The Host goes through http_request itself: the local gateway routes by
# canister id and carries no other host to the canister.
at_host() { flat "$(call "$OP" git http_request "(record { method = \"${3:-GET}\"; url = \"$2\"; headers = vec { record { \"host\"; \"$1\" } }; body = blob \"\" })" --query)"; }
expect "a stranger to the repo may not name the domains" "$(ic "$V1" set_site_domains '("e2e-app", vec { "app.example" })')" 'has no part in a repo named e2e-app'
# A domain a list adds is the site's only with its proof: a TXT record at
# _ic-git.<domain> that reads the repo's name, as both resolvers answer it
# (crates/authority/src/dns_proof.rs). Until 2026-12 the first repo to
# name a domain held it.
expect "a domain without its proof is refused" "$(ic "$TEN" set_site_domains '("e2e-app", vec { "App.Example."; "www.app.example" })')" 'app.example is not shown to be this site..?s: .*_ic-git.app.example'
dns '{"a": {"_ic-git.app.example": ["e2e-app"], "_ic-git.www.app.example": ["e2e-app"]}, "b": {"_ic-git.app.example": ["other", "e2e-app"]}}'
expect "  ...and one that only one resolver has yet" "$(ic "$TEN" set_site_domains '("e2e-app", vec { "App.Example."; "www.app.example" })')" 'www.app.example: .* finds the TXT record.*try again in a few minutes'
refuse "  ...and neither is the site's" "$(flat "$(ic "$TEN" get_site '("e2e-app")' --query)")" 'app.example'
dns '{"a": {"_ic-git.app.example": ["e2e-app"], "_ic-git.www.app.example": ["e2e-app"], "_ic-git.evil.example": ["other"]}, "b": {"_ic-git.app.example": ["other", "e2e-app"], "_ic-git.www.app.example": ["e2e-app"], "_ic-git.evil.example": ["other"]}}'
expect "the owner names them, as looked up" "$(ic "$TEN" set_site_domains '("e2e-app", vec { "App.Example."; "www.app.example" })')" 'Ok'
expect "  ...each looked up at both resolvers, the outcalls through consensus" "$(sort -u "$DNS_ASKED" | tr '\n' ' ')" '^a _ic-git.app.example a _ic-git.www.app.example b _ic-git.app.example b _ic-git.www.app.example $'
expect "an operator's call is proven as an owner's" "$(ic "$OP" set_site_domains '("e2e-app", vec { "app.example"; "www.app.example"; "evil.example" })')" 'evil.example is not shown to be this site..?s: .*reads .{1,2}e2e-app.*\[.{1,2}other.{1,2}\]'
expect "  ...get_site lists them" "$(flat "$(ic "$TEN" get_site '("e2e-app")' --query)")" 'domains = vec \{ "app.example"; "www.app.example" \}'
expect "  ...and /.well-known/ic-domains does, for the boundary nodes" "$(curl -s "http://$HOST/.well-known/ic-domains")" '^www.app.example$'
# A push at a site's domain is refused before anything is charged, so the
# filter does not take one in: until 2026-11 it read the path alone, and
# a token's holder could send 2 MiB of it for nothing.
DTOK=$(ic "$TEN" create_push_token '("e2e-app", null, null)' | ok_text)
DAUTH=$(printf 'ic:%s' "$DTOK" | base64 | tr -d '\n')
expect "a push at a site's domain is not taken in" "$(ic "$TEN" http_request_update "(record { method = \"POST\"; url = \"/e2e-app.git/git-receive-pack\"; headers = vec { record { \"host\"; \"app.example\" }; record { \"authorization\"; \"Basic $DAUTH\" } }; body = blob \"x\" })")" 'only a push comes here'
expect "  ...the same at the canister's own host is" "$(ic "$TEN" http_request_update "(record { method = \"POST\"; url = \"/e2e-app.git/git-receive-pack\"; headers = vec { record { \"host\"; \"$HOST\" }; record { \"authorization\"; \"Basic $DAUTH\" } }; body = blob \"x\" })")" 'unpack|ng '
ic "$TEN" revoke_push_token "(\"$DTOK\")" >/dev/null
expect "  ...certified, at the verifying gateway" "$(at_gateway /.well-known/ic-domains)" '^app.example www.app.example +200$'
# The domain form (certify.rs): the certificate covers the request's Host
# and method, so a domain's / is told from another's and from the index.
# The local gateway routes by canister id alone, so the domain's answers
# are read from http_request itself; the canister host's answers at the
# same paths, the index and its 404 beside them, through the gateway.
# (candid prints the quotes inside the expression's text escaped)
expect "the site at its domain, certified by its Host" "$(at_host app.example /)" 'certified_request_headers:\[\\"host\\"\].*"IC-Certificate"'
refuse "  ...and not sandboxed: the domain's origin is the site's own" "$(at_host app.example /)" '"Content-Security-Policy"; "sandbox'
expect "  ...a file of it, at its other domain" "$(at_host www.app.example /index.html)" 'certified_request_headers:\[\\"host\\"\].*"IC-Certificate"'
expect "  ...and its miss, at the root wildcard" "$(at_host app.example /nope)" 'not found in site bundle.*expr_path=:2dn3gmlodHRwX2V4cHJjPCo\+:'
# Under /site/ the canister host holds its sites: the domain's 404 is at
# the most specific entry there, a site's URL, its wildcard, the no-site
# wildcard (the expression paths, CBOR then base64).
expect "  ...at a URL of a site at the canister host" "$(at_host app.example /site/e2e-app/b.txt)" 'not found in site bundle.*expr_path=:2dn3hWlodHRwX2V4cHJkc2l0ZWdlMmUtYXBwZWIudHh0YzwkPg==:'
expect "  ...at a site's wildcard" "$(at_host app.example /site/e2e-app/nope)" 'not found in site bundle.*expr_path=:2dn3hGlodHRwX2V4cHJkc2l0ZWdlMmUtYXBwYzwqPg==:'
expect "  ...at the no-site wildcard" "$(at_host app.example /site/nope/)" 'not found in site bundle.*expr_path=:2dn3g2lodHRwX2V4cHJkc2l0ZWM8Kj4=:'
expect "the index keeps its place at the verifying gateway, beside the domain's root" "$(at_gateway /)" '^ic-git +repos: .*e2e-app.* 200$'
# The canister's own answers are certified for its own host alone, with
# the Host covered as a domain's are (certify.rs `here`): an answer
# certified there cannot be passed off at a domain, or at a spelling of
# the canister's host that is not its own. Until 2026-12 they covered
# the response alone, at any Host.
expect "  ...certified by its Host" "$(at_host "$NHOST" /)" 'certified_request_headers:\[\\"host\\"\].*"IC-Certificate"'
refuse "  ...and given no certificate at another spelling of the canister's host" "$(at_host "$G.icp1.io" /)" '"IC-Certificate"'
expect "  ...which the verifying gateway refuses there" "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT/?canisterId=$G")" '^5[0-9][0-9]$'
expect "  ...as it does a site's page" "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT/site/e2e-app/b.txt?canisterId=$G")" '^5[0-9][0-9]$'
expect "  ...while the domains file, the same on every host, passes" "$(flat "$(curl -s -w ' %{http_code}' "http://localhost:$PORT/.well-known/ic-domains?canisterId=$G")")" '^app.example www.app.example +200$'
expect "  ...and the domain's page is, there, the canister host's 404" "$(at_gateway /index.html)" '^not found +404$'
expect "the site at its domain, from its root" "$(at_host app.example /)" "X-Ic-Git-Commit\"; \"$TIP\".*status_code = 200"
expect "  ...with its port, a blob of it" "$(at_host www.app.example:443 /index.html)" 'X-Ic-Git-Path"; "site/index.html".*status_code = 200'
expect "  ...and nothing else of the canister there" "$(at_host app.example '/e2e-app.git/info/refs?service=git-upload-pack')" 'status_code = 404'
expect "  ...not its JSON API" "$(at_host app.example /api/e2e-app/info)" 'not found in site bundle.*status_code = 404'
expect "  ...nor a write" "$(at_host app.example /e2e-app.git/git-receive-pack POST)" 'status_code = 404'
refuse "another host is not the site" "$(at_host other.example /)" '"X-Ic-Git-Commit"; "'
expect "a domain under the IC's own is refused" "$(ic "$TEN" set_site_domains '("e2e-app", vec { "x.icp0.io" })')" 'own domains, where a host names a canister'
expect "  ...and one naming a canister under any other" "$(ic "$TEN" set_site_domains "(\"e2e-app\", vec { \"$G.gateway.example\" })")" 'has a canister id for a label'
expect "  ...and the list before it stays" "$(curl -s "http://$HOST/.well-known/ic-domains")" '^app.example$'
MANY=$(python3 -c 'print("; ".join("\"d%d.example\"" % i for i in range(9)))')
# The owner pays for a change of domains, and for nothing the canister
# refuses: a list longer than a site may have is refused for its length.
BAL0=$(ten_balance)
expect "a list of more than eight is refused" "$(ic "$TEN" set_site_domains "(\"e2e-app\", vec { $MANY })")" 'at most 8 domains'
expect "  ...and costs nothing" "$(ten_balance)" "^$BAL0\$"
ASKED=$(wc -l <"$DNS_ASKED")
expect "one domain is kept for the cut" "$(ic "$TEN" set_site_domains '("e2e-app", vec { "app.example" })')" 'Ok'
expect "  ...a name the site holds is not looked up again" "$(wc -l <"$DNS_ASKED")" "^ *$ASKED\$"
BAL1=$(ten_balance)
expect "  ...and the owner paid for the change" "$([ "$BAL1" -lt "$BAL0" ] && echo paid)" 'paid'
refuse "  ...the other is gone" "$(curl -s "http://$HOST/.well-known/ic-domains")" 'www'
# A domain no site holds -- given up, as www.app.example was just now,
# while the boundary nodes may still route it here -- is served nothing
# of the canister but the domains file (site.rs host_of). Until 2026-12
# it was the canister's own host there: its sites, index and API.
expect "a domain given up is served nothing: not a site under /site/" "$(at_host www.app.example /site/e2e-app/)" 'status_code = 404'
refuse "  ...nor the index" "$(at_host www.app.example /)" 'repos:'
expect "  ...nor the API" "$(at_host www.app.example /api/e2e-app/info)" 'status_code = 404'
expect "  ...but the domains file" "$(at_host www.app.example /.well-known/ic-domains)" 'status_code = 200'
# A domain moves from one site to another in one call, with its proof
# (docs/TENANCY.md, "Custom domains"): the holder loses that name and
# nothing else, and the domain is served as the one site or the other,
# each certified there as itself. Until 2026-12 a move was two calls, and
# the domain answered the 404 above between them.
expect "the site names the domain it gave up again" "$(ic "$TEN" set_site_domains '("e2e-app", vec { "app.example"; "www.app.example" })')" 'Ok'
expect "another site is refused a held domain without its proof" "$(ic "$TEN" set_site_domains '("e2e-doubled", vec { "www.app.example" })')" 'www.app.example is not shown to be this site..?s: .*reads .{1,2}e2e-doubled'
expect "  ...which stays the holder's" "$(at_host www.app.example /index.html)" 'X-Ic-Git-Repo"; "e2e-app".*status_code = 200'
# A site past the walk's bounds is certified nowhere, and a domain, which
# has no raw host, serves nothing it cannot certify (crates/git/src/
# certify.rs): it is not named there, its proof or not.
dns '{"a": {"_ic-git.app.example": ["e2e-app"], "_ic-git.www.app.example": ["e2e-doubled"]}, "b": {"_ic-git.app.example": ["other", "e2e-app"], "_ic-git.www.app.example": ["e2e-doubled"]}}'
expect "a site too large to certify at a domain is refused it, with its proof" "$(ic "$TEN" set_site_domains '("e2e-doubled", vec { "www.app.example" })')" 'more pages than are certified at 1 domain'
expect "  ...which stays the holder's" "$(at_host www.app.example /index.html)" 'X-Ic-Git-Repo"; "e2e-app".*status_code = 200'
expect "another site of the tenant's, served" "$(ic "$TEN" set_site '("e2e-super", "")')" 'Ok'
dns '{"a": {"_ic-git.app.example": ["e2e-app"], "_ic-git.www.app.example": ["e2e-super"]}, "b": {"_ic-git.app.example": ["other", "e2e-app"], "_ic-git.www.app.example": ["e2e-super"]}}'
expect "with its proof the other site takes it, in one call" "$(ic "$TEN" set_site_domains '("e2e-super", vec { "www.app.example" })')" 'Ok'
expect "  ...served there as that site" "$(at_host www.app.example /a)" 'X-Ic-Git-Repo"; "e2e-super".*status_code = 200'
expect "  ...the holder keeps its other domain" "$(flat "$(ic "$TEN" get_site '("e2e-app")' --query)")" 'domains = vec \{ "app.example" \}'
expect "  ...served there as before" "$(at_host app.example /)" "X-Ic-Git-Commit\"; \"$TIP\".*status_code = 200"
expect "  ...and certified by its Host" "$(at_host app.example /)" 'certified_request_headers:\[\\"host\\"\].*"IC-Certificate"'
expect "  ...and the domains file lists each once" "$(curl -s "http://$HOST/.well-known/ic-domains" | tr '\n' ' ')" '^app.example www.app.example $'
dns '{"a": {"_ic-git.app.example": ["e2e-app"], "_ic-git.www.app.example": ["e2e-app"]}, "b": {"_ic-git.app.example": ["other", "e2e-app"], "_ic-git.www.app.example": ["e2e-app"]}}'
expect "the first site takes it back with its own proof" "$(ic "$TEN" set_site_domains '("e2e-app", vec { "app.example"; "www.app.example" })')" 'Ok'
expect "  ...served there as that site" "$(at_host www.app.example /index.html)" "X-Ic-Git-Commit\"; \"$TIP\".*status_code = 200"
expect "  ...certified for its Host in the call that moved it" "$(at_host www.app.example /index.html)" 'certified_request_headers:\[\\"host\\"\].*"IC-Certificate"'
expect "  ...and the other site holds no domain" "$(flat "$(ic "$TEN" get_site '("e2e-super")' --query)")" 'domains = vec \{\}'
expect "one domain is kept for the cut, again" "$(ic "$TEN" set_site_domains '("e2e-app", vec { "app.example" })')" 'Ok'

ic "$TEN" set_required_votes '("e2e-app", 1 : nat32)' >/dev/null
expect "votes required, nothing approved: 404" "$(served)" '^404'
ic "$TEN" vote "(\"e2e-app\", \"$TIP\", true)" >/dev/null
expect "approved: served" "$(served)" "^200 $TIP"
commit site/index.html '<!doctype html><title>v2</title><h1>two</h1>' site-v2
signed "$URL" >/dev/null || true
NEW=$(git -C "$W" rev-parse HEAD)
expect "new push, unapproved: the approved commit stays up" "$(served)" "^200 $TIP"
ic "$TEN" vote "(\"e2e-app\", \"$NEW\", true)" >/dev/null
expect "new push approved: served" "$(served)" "^200 $NEW"
expect "  ...certified, at the verifying gateway" "$(nserved)" "^200 $NEW"
ic "$TEN" vote "(\"e2e-app\", \"$NEW\", false)" >/dev/null
expect "approval withdrawn: rolled back" "$(served)" "^200 $TIP"
expect "  ...certified, at the verifying gateway" "$(nserved)" "^200 $TIP"
ic "$TEN" vote "(\"e2e-app\", \"$NEW\", true)" >/dev/null
# A push never takes the site back: a merge whose first parent is the older
# approved commit and whose second is the tip (git merge -s ours, from the
# old commit) is a fast-forward, and its first parents lead back to $TIP.
git -C "$W" checkout -q -b back "$TIP"
git -C "$W" merge -q -s ours --no-edit main
git -C "$W" checkout -q main
git -C "$W" merge -q --ff-only back
expect "a writer's merge -s ours back to the older approved commit: taken, a fast-forward" "$(signed "$URL")" 'main -> main'
expect "  ...and the site stays on the newer one" "$(served)" "^200 $NEW"

section "a large site"
# docs/LARGE_SITES.md, section 2: a file past one answer (crates/git/src/
# site.rs MAX_BODY) is answered in chunks, each certified on its own
# (certify.rs): the first, 206, to a request without Range, and each next
# one to the gateway's Range for it, its Content-Range certified with it.
# The verifying gateway asks for them in turn, checks each, and gives the
# client the file whole. Section 4: a bundle's 200.html answers every
# miss, with 200, so a single-page app's deep links load.
ic "$TEN" create_repo '("e2e-large")' >/dev/null
GT=$(ic "$TEN" create_push_token '("e2e-large", null, null)' | ok_text)
GW=$WORK/large
git init -q -b main "$GW"
head -c 6000000 /dev/urandom >"$GW/main.js"
printf '<!doctype html><title>large</title><div id=root></div>\n' >"$GW/index.html"
cp "$GW/index.html" "$GW/200.html"
printf 'OTTO' >"$GW/font.otf"
# A folder named as Next.js names a dynamic route's, whose files a browser
# asks for percent-encoded (%5Bpool%5D).
mkdir -p "$GW/[pool]"
printf 'export const pool = 1;\n' >"$GW/[pool]/layout.js"
git -C "$GW" add -A
git -C "$GW" -c user.name=E2E -c user.email=e2e@local commit -qm large
expect "a site with a 6 MB script, uploaded" "$(cd "$ROOT" && node tools/ic-upload.mjs "http://ic:$GT@$HOST/e2e-large.git" main --dir "$GW" 2>&1)" ' -> main'
expect "  ...served" "$(ic "$TEN" set_site '("e2e-large", "")')" 'Ok'
LG="http://$NHOST/site/e2e-large"
# "<status> <bytes>" of a fetch, its headers in $WORK/lh and its body in
# $WORK/lb; hdr NAME reads a header of it.
fetched() { curl -s -D "$WORK/lh" -o "$WORK/lb" -w '%{http_code} %{size_download}' "$@" || true; }
hdr() { tr -d '\r' <"$WORK/lh" | grep -i "^$1:" | head -1 | cut -d' ' -f2-; }
same_as() { cmp -s "$1" "$WORK/lb" && echo same || echo differs; }
expect "the verifying gateway gives the script whole, every chunk checked" "$(fetched "$LG/main.js")" '^200 6000000$'
expect "  ...the committed bytes" "$(same_as "$GW/main.js")" '^same$'
expect "  ...as a script, named in the commit" "$(hdr content-type) $(hdr x-ic-git-path) $(hdr x-ic-git-commit)" "^text/javascript; charset=utf-8 main.js $(git -C "$GW" rev-parse HEAD)\$"
expect "  ...and HEAD" "$(curl -s -I -o /dev/null -w '%{http_code}' "$LG/main.js")" '^200$'
expect "  ...of its length" "$(curl -s -I "$LG/main.js" | tr -d '\r' | grep -i '^content-length:' | cut -d' ' -f2)" '^6000000$'
expect "the raw host gives it whole too" "$(fetched "http://$HOST/site/e2e-large/main.js") $(same_as "$GW/main.js")" '^200 6000000 same$'
expect "a file under [pool], asked for percent-encoded, at the verifying gateway" "$(fetched "$LG/%5Bpool%5D/layout.js") $(same_as "$GW/[pool]/layout.js")" '^200 [0-9]+ same$'
expect "  ...and at the raw host" "$(fetched "http://$HOST/site/e2e-large/%5Bpool%5D/layout.js") $(same_as "$GW/[pool]/layout.js")" '^200 [0-9]+ same$'
head -c 3800000 "$GW/main.js" | tail -c 1900000 >"$WORK/chunk1"
expect "a range of it, as a player asks: the chunk, certified for that Range" "$(fetched -H 'Range: bytes=1900000-' "$LG/main.js") $(hdr content-range) $(same_as "$WORK/chunk1")" '^206 1900000 bytes 1900000-3799999/6000000 same$'
expect "  ...the last, shorter" "$(fetched -H 'Range: bytes=5700000-' "$LG/main.js") $(hdr content-range)" '^206 300000 bytes 5700000-5999999/6000000$'
expect "a font, as a font" "$(fetched "$LG/font.otf") $(hdr content-type)" '^200 4 font/otf$'
expect "a deep link is the site's 200.html, certified" "$(fetched "$LG/deep/link") $(hdr x-ic-git-path) $(same_as "$GW/index.html")" '^200 [0-9]+ 200.html same$'
expect "  ...and HEAD" "$(curl -s -I -o /dev/null -w '%{http_code}' "$LG/deep/link")" '^200$'
expect "  ...as is every miss, a missing script's too" "$(fetched "$LG/gone.js") $(hdr x-ic-git-path)" '^200 [0-9]+ 200.html$'
expect "  ...while a site without one keeps its 404" "$(at_gateway /site/e2e-app/deep/link)" '^not found in site bundle +404$'
# At a domain, the Host is in every chunk's certificate too; the local
# gateway routes by canister id alone, so http_request is asked itself.
chunk_at() { flat "$(call "$OP" git http_request "(record { method = \"${4:-GET}\"; url = \"$2\"; headers = vec { record { \"host\"; \"$1\" }; record { \"range\"; \"$3\" } }; body = blob \"\" })" --query | grep -v '^ *body = ')"; }
cp "$DNS_RECORDS" "$WORK/dns-before"
dns '{"a": {"_ic-git.large.example": ["e2e-large"]}, "b": {"_ic-git.large.example": ["e2e-large"]}}'
expect "at its domain" "$(ic "$TEN" set_site_domains '("e2e-large", vec { "large.example" })')" 'Ok'
LAST=$(chunk_at large.example /main.js 'bytes=5700000-')
expect "  ...a chunk is certified for the Host and the Range" "$LAST" 'certified_request_headers:\[\\"host\\",\\"range\\"\].*"IC-Certificate"'
expect "  ...with its place in the file" "$LAST" '"Content-Range"; "bytes 5700000-5999999/6000000".*status_code = 206'
expect "  ...and for HEAD" "$(chunk_at large.example /main.js 'bytes=5700000-' HEAD)" 'certified_request_headers:\[\\"host\\",\\"range\\"\].*"IC-Certificate".*status_code = 206'
DEEP=$(at_host large.example /deep/link)
expect "  ...a deep link there is the 200.html, certified by its Host" "$DEEP" '"X-Ic-Git-Path"; "200.html".*certified_request_headers:\[\\"host\\"\].*"IC-Certificate".*status_code = 200'
expect "  ...at the root wildcard" "$DEEP" 'expr_path=:2dn3gmlodHRwX2V4cHJjPCo\+:'
expect "the domain is given up again" "$(ic "$TEN" set_site_domains '("e2e-large", vec {})')" 'Ok'
cp "$WORK/dns-before" "$DNS_RECORDS"

section "site hosts"
# docs/LARGE_SITES.md, section 1: a site at an origin of its own. The git
# canister creates a canister for it, installs the site host module it
# carries, is its only controller, and copies each commit the site serves
# to it: the manifest whole, the blobs the host does not hold. The owner
# pays the creation and first cycles, and each byte a copy sends, and gets
# back what the host holds when it is deleted, as it arrives at the
# authority, whose own record of the host (get_site_host_record) is what
# every cycle moves by (docs/TENANCY.md, "Site hosts").
host_of() { ic "$TEN" get_site_host '("e2e-large")' --query; }
# A field of the authority's record of it, read as host_field reads.
rec_field() { ic "$TEN" get_site_host_record '("e2e-large")' --query | sed -E 's/([0-9])_/\1/g' | sed -n "s/^ *$1 = \\(.*\\);\$/\\1/p" | head -1 | sed -E 's/ : [a-z0-9]+$//; s/^opt //; s/"//g'; }
# A call to the site host, read with its interface (its module carries none).
at_sh() { local who=$1 m=$2; shift 2; call "$who" "$SH" "$m" "$@" --candid "$ROOT/canisters/site/site.did"; }
# A field of it, its digit groups joined, its type and quotes gone.
host_field() { host_of | sed -E 's/([0-9])_/\1/g' | sed -n "s/^ *$1 = \\(.*\\);\$/\\1/p" | head -1 | sed -E 's/ : [a-z0-9]+$//; s/^opt //; s/"//g'; }
# The git canister's cycles.
git_cycles() { call "$OP" git cycle_balance --query | sed -n 's/.*(\([0-9_]*\) : nat64).*/\1/p' | tr -d _; }
host_commit() { host_of | sed -n 's/.*commit = opt "\([0-9a-f]*\)".*/\1/p'; }
# Wait for the host to serve commit $1: the copy runs on a timer.
host_serves() { for _ in $(seq 120); do [ "$(host_commit)" = "$1" ] && return 0; sleep 1; done; return 1; }
expect "a repo has no site host until its owner asks" "$(host_of)" '^\(null\)$'
expect "  ...nobody else may ask" "$(ic "$V1" set_site_host '("e2e-large", true)')" 'Err'
expect "  ...nor for a repo that serves no site" "$(ic "$TEN" set_site_host '("e2e-pulls", true)')" 'Err'
BAL_H=$(ten_balance)
GIT_CYC0=$(git_cycles)
OUT=$(ic "$TEN" set_site_host '("e2e-large", true)')
expect "the owner turns one on" "$OUT" 'Ok = opt principal "'
SH=$(printf '%s' "$OUT" | sed -n 's/.*principal "\([^"]*\)".*/\1/p')
# The balance is read once the copy is done: the copy is charged too, on
# a timer, so the balance alone does not say what the creation cost. The
# authority's record does.
expect "  ...charged its creation and first cycles, on the authority's record" "$(rec_field canister) $(rec_field paid)" "^principal $SH 1500000000000\$"
expect "  ...asked again, the same one, nothing charged or sent" "$(ic "$TEN" set_site_host '("e2e-large", true)') $(rec_field paid)" "principal \"$SH\".* 1500000000000\$"
INFO=$(cd "$WORK" && dfx canister info "$SH" --identity "$OP" 2>&1 || true)
expect "  ...the git canister its only controller" "$(flat "$INFO")" "Controllers: $G Module hash"
expect "  ...running the module the git canister carries" "$(flat "$INFO")" "Module hash: 0x$(ic "$TEN" site_host_module --query | sed -n 's/.*opt "\([0-9a-f]*\)".*/\1/p')"
LARGE_TIP=$(git -C "$GW" rev-parse HEAD)
host_serves "$LARGE_TIP" || true
SH_INSTALLED=$(at_sh "$TEN" status --query | sed -E 's/([0-9])_/\1/g' | sed -n 's/^ *installed = \([0-9]*\) : nat64;$/\1/p')
# Four blobs: 200.html is index.html, and git keeps it once.
expect "  ...and copied the site" "$(host_field commit) $(host_field error) $(host_field sent_blobs)" "^$LARGE_TIP null 4\$"
H1_INSTR=$(host_field instructions); H1_BYTES=$(host_field sent_bytes)
# The owner paid for the copy by the byte, at the push price: the blobs
# sent and the pages staged, in a few charges of the push's base.
COPY1=$(( BAL_H - 1500000000000 - $(ten_balance) ))
expect "  ...at its owner's cost, by the byte" "$([ "$COPY1" -ge $((5000 * H1_BYTES)) ] && [ "$COPY1" -le $((5000 * H1_BYTES + 1000000000)) ] && echo "paid $COPY1")" '^paid '
GIT_CYC1=$(git_cycles)
SHL="http://$SH.localhost:$PORT"
expect "at its own origin, the verifying gateway gives the script whole, every chunk checked" "$(fetched "$SHL/main.js") $(same_as "$GW/main.js")" '^200 6000000 same$'
expect "  ...as a script" "$(hdr content-type)" '^text/javascript; charset=utf-8$'
expect "  ...a range of it, certified for that Range" "$(fetched -H 'Range: bytes=1900000-' "$SHL/main.js") $(hdr content-range) $(same_as "$WORK/chunk1")" '^206 1900000 bytes 1900000-3799999/6000000 same$'
expect "  ...the index at the root" "$(fetched "$SHL/") $(same_as "$GW/index.html")" '^200 [0-9]+ same$'
expect "  ...a deep link is the 200.html" "$(fetched "$SHL/deep/link") $(same_as "$GW/index.html")" '^200 [0-9]+ same$'
expect "  ...a file under [pool], asked for percent-encoded" "$(fetched "$SHL/%5Bpool%5D/layout.js") $(same_as "$GW/[pool]/layout.js")" '^200 [0-9]+ same$'
expect "  ...with no sandbox: the page keeps its origin" "[$(hdr content-security-policy)]" '^\[\]$'
expect "  ...and nosniff, which a site host sends unasked" "[$(hdr x-content-type-options)]" '^\[nosniff\]$'
expect "  ...and says where it comes from" "$(curl -s "$SHL/.well-known/ic-git-site" | python3 -c 'import json, sys; d = json.load(sys.stdin); print(d["repo"], d["commit"], d["git_canister"])')" "^e2e-large $LARGE_TIP $G\$"
expect "  ...and so does the raw host" "$(fetched "http://$SH.raw.localhost:$PORT/main.js") $(same_as "$GW/main.js")" '^200 6000000 same$'
# Its domains are the host's: it lists them for the boundary nodes and
# serves the site at them, and the git canister neither lists nor serves
# them. The local gateway routes by canister id alone, so http_request is
# asked with the Host itself.
cp "$DNS_RECORDS" "$WORK/dns-before-host"
dns '{"a": {"_ic-git.large.example": ["e2e-large"]}, "b": {"_ic-git.large.example": ["e2e-large"]}}'
expect "a domain of a site with a host" "$(ic "$TEN" set_site_domains '("e2e-large", vec { "large.example" })')" 'Ok'
host_lists() { for _ in $(seq 60); do [ "$(curl -s "$SHL/.well-known/ic-domains")" = "$1" ] && return 0; sleep 1; done; return 1; }
expect "  ...is listed by the host, certified" "$(host_lists large.example && echo listed)" '^listed$'
refuse "  ...and not by the git canister" "$(curl -s "http://$HOST/.well-known/ic-domains")" 'large.example'
sh_at_host() { flat "$(at_sh "$OP" http_request "(record { method = \"GET\"; url = \"$2\"; headers = vec { record { \"host\"; \"$1\" } }; body = blob \"\" })" --query | grep -v '^ *body = ')"; }
expect "  ...which serves the site there, certified" "$(sh_at_host large.example /)" '"X-Ic-Git-Path"; "index.html".*"IC-Certificate".*status_code = 200'
expect "  ...where the git canister serves nothing" "$(at_host large.example /)" 'status_code = 404'
if command -v node >/dev/null; then
  # The verifier's core reads it as the extensions do (core/verifier.js,
  # readSiteHost): its controllers and its module from a certified
  # read_state, the module held to the ic-git#site-host record, and its
  # repo from its own certified answer at /.well-known/ic-git-site, both
  # certificates checked against this replica's root key. This network
  # has no registry, so the record is stood in for: the module the git
  # canister says it carries, as the authority would have recorded it.
  cat >"$WORK/site-host.mjs" <<'EOF'
import { readFileSync } from 'node:fs';
const [root, port, sh, git, module, tip, entry] = process.argv.slice(2);
const V = new Function(readFileSync(root + '/core/bls12-381.js', 'utf8') + readFileSync(root + '/core/verifier.js', 'utf8') + '\nreturn Verifier;')();
const api = 'http://127.0.0.1:' + port;
// The replica's root key, from its status: a CBOR map whose root_key is
// a 133-byte string (0x58 0x85).
const st = Buffer.from(await (await fetch(api + '/api/v2/status')).arrayBuffer());
const at = st.indexOf(Buffer.from('root_key')) + 8;
if (st[at] !== 0x58 || st[at + 1] !== 133) throw new Error('no root key in the status');
const rootKey = st.subarray(at + 2, at + 2 + 133).toString('hex');
// A registry that holds one record, whatever key is asked: (commit,
// bundleHash, updatedAt), as the contract's get() answers.
// And for a key that ends in #site, the site's: the commit it serves and
// the sha256 of its entrypoint.
const SITE = Buffer.from('#site').toString('hex'), HOST_KEY = Buffer.from('#site-host').toString('hex');
const registry = hash => ({ providerOnly: true, providerName: 'the stand-in registry', provider: { request: async ({ method, params }) =>
  method === 'eth_chainId' ? '0x' + V.DEFAULTS.chainId.toString(16)
    : params[0].data.includes(SITE) && !params[0].data.includes(HOST_KEY) ? '0x' + tip.padEnd(64, '0') + entry + '1'.padStart(64, '0')
    : '0x' + 'c'.repeat(40).padEnd(64, '0') + hash + '1'.padStart(64, '0') } });
const say = r => r.siteHost ? 'site host ' + r.repo + ' ' + r.commit : 'not: ' + r.checks.filter(c => !c.ok).map(c => c.id + ' ' + c.detail).join('; ');
console.log(say(await V.readSiteHost(sh, { icApi: api, rootKey, git, ...registry(module) })));
const other = await V.readSiteHost(sh, { icApi: api, rootKey, git: 'aaaaa-aa', ...registry(module) });
console.log(other.siteHost ? 'another git canister: taken' : 'another git canister: refused');
const foreign = await V.readSiteHost(sh, { icApi: api, rootKey, git, ...registry('ee'.repeat(32)) });
console.log('another module recorded: ' + say(foreign));
// Its pages, as the extensions check them (verify with siteHost and
// path): the core finds each address's file in the commit as the host
// serves it -- the root, the 200.html for an address with no file and for
// a directory with no index.html, the 200.html by its own name -- and
// takes a script for no page.
// node's fetch does not resolve a name under .localhost, so the host's
// pages are asked of the gateway at its address, with the host's name in
// the Host header, as curl asks above.
const base = 'http://' + sh + '.localhost:' + port + '/';
const { request } = await import('node:http');
const viaGateway = (url, init) => !url.startsWith(base) ? fetch(url, init) : new Promise((resolve, reject) => {
  const req = request({ host: '127.0.0.1', port, path: '/' + url.slice(base.length), headers: { host: sh + '.localhost:' + port } }, res => {
    const parts = [];
    res.on('data', c => parts.push(c));
    res.on('end', () => { const b = Buffer.concat(parts); resolve({ ok: res.statusCode === 200, status: res.statusCode, redirected: false, url: '', arrayBuffer: async () => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }); });
  });
  req.on('error', reject);
  req.end();
});
const page = async path => {
  const r = await V.verify({ siteHost: sh, siteHostUrl: base, fetch: viaGateway, path, icApi: api, rootKey, git, ...registry(module) });
  const bad = r.checks.find(c => !c.ok);
  return '/' + (path || '') + ' ' + (r.verified ? 'verified ' + r.path : 'refused ' + bad.id + ' ' + bad.detail) + ' [' + r.checks.map(c => c.id).join(' ') + ']';
};
for (const path of [undefined, 'deep/link', '%5Bpool%5D/', '200.html', '%5Bpool%5D/layout.js', 'main.js/x']) console.log('page ' + await page(path));
// Whose a name under a zone is, as the extensions learn it (siteAtDomain,
// with `example` for a zone here): the git canister says where to look,
// and the host's certified list of its domains is what is taken.
const named = async domain => {
  const r = await V.siteAtDomain(domain, { zones: ['example'], icApi: api, rootKey, git, ...registry(module) });
  const bad = r.checks.find(c => !c.ok);
  return domain + ' ' + (r.ok ? 'is ' + r.repo + ' at ' + r.siteHost : 'none ' + bad.id + ' ' + bad.detail) + ' [' + r.checks.map(c => c.id).join(' ') + ']';
};
for (const domain of ['large.example', 'nobody.example', 'app.example']) console.log('name ' + await named(domain));
EOF
  OUT=$(node "$WORK/site-host.mjs" "$ROOT" "$PORT" "$SH" "$G" "$(ic "$TEN" site_host_module --query | sed -n 's/.*opt "\([0-9a-f]*\)".*/\1/p')" "$LARGE_TIP" "$(shasum -a 256 "$GW/index.html" | cut -d' ' -f1)" 2>&1 || true)
  expect "  ...which the verifier's core reads as a site host of this git canister, certified" "$(flat "$OUT")" "site host e2e-large $LARGE_TIP "
  expect "  ...and of no other" "$(flat "$OUT")" 'another git canister: refused'
  expect "  ...and not while the record names another module" "$(flat "$OUT")" "another module recorded: not: H0 it runs module .* not ic-git's site host module"
  expect "  ...its root verifies there, as the extensions check it" "$(flat "$OUT")" 'page / verified index.html \[H1 H0 H2 R B D E\]'
  expect "  ...a deep link verifies as the 200.html the host answers it with" "$(flat "$OUT")" 'page /deep/link verified 200.html \[H1 H0 H2 R B P D E\]'
  expect "  ...a directory with no index.html too" "$(flat "$OUT")" 'page /%5Bpool%5D/ verified 200.html \['
  PAGES=$(printf '%s\n' "$OUT" | grep '^page ' || true)
  expect "  ...and the 200.html by its own name" "$PAGES" '^page /200.html verified 200.html \['
  expect "  ...and an address under a file" "$(printf '%s\n' "$OUT" | grep -A3 '^page /main.js/x' || printf '%s\n' "$OUT" | tail -5)" '^page /main.js/x verified 200.html \['
  NAMES=$(printf '%s\n' "$OUT" | grep '^name ' || true)
  expect "  ...its domain is learned as its site's, from its certified list" "$NAMES" "^name large.example is e2e-large at $SH \\[Z1 Z2 H1 H0 H2 H3\\]"
  expect "  ...a name no site holds is none" "$NAMES" '^name nobody.example none Z1 no site holds it'
  expect "  ...nor is one of a site the git canister serves itself" "$NAMES" '^name app.example none Z2 e2e-app is served by the git canister itself'
  expect "  ...a script of the commit is no page" "$(flat "$OUT")" 'page /%5Bpool%5D/layout.js refused P it is \[pool\]/layout.js, which is no HTML page'
fi
expect "its writes are the git canister's alone" "$(at_sh "$TEN" drain "(principal \"$T\")")" 'only a controller'
expect "  ...the stage too" "$(at_sh "$TEN" stage '(record { reset = true; pages = vec {} })')" 'only a controller'
# A push: the host is sent the manifest and the one changed blob, and the
# site's _headers, which the site host serves (and the git canister's
# /site/ does not: it shares an origin).
printf '<!doctype html><title>large, again</title><div id=root></div>\n' >"$GW/index.html"
printf '/*\n  Content-Security-Policy: default-src '"'"'self'"'"'\n  X-Frame-Options: DENY\n  Strict-Transport-Security: max-age=600\n' >"$GW/_headers"
git -C "$GW" add -A
git -C "$GW" -c user.name=E2E -c user.email=e2e@local commit -qm again
expect "a push to the site" "$(cd "$ROOT" && node tools/ic-upload.mjs "http://ic:$GT@$HOST/e2e-large.git" main --dir "$GW" 2>&1)" ' -> main'
LARGE_TIP2=$(git -C "$GW" rev-parse HEAD)
host_serves "$LARGE_TIP2" || true
expect "  ...is copied to the host, only what changed" "$(host_field commit) $(host_field error) $(host_field sent_blobs)" "^$LARGE_TIP2 null 2\$"
expect "  ...which serves it" "$(fetched "$SHL/") $(same_as "$GW/index.html")" '^200 [0-9]+ same$'
expect "  ...with the site's own headers, certified" "$(hdr content-security-policy) | $(hdr x-frame-options)" "^default-src 'self' \\| DENY\$"
# Strict-Transport-Security is asked of the canister itself: the local
# gateway sends one of its own in place of the site's at both of the
# host's addresses (dfx 0.31: max-age=31536000; includeSubDomains).
OWN=$(flat "$(at_sh "$TEN" http_request '(record { method = "GET"; url = "/"; headers = vec {}; body = blob "" })' --query)")
expect "  ...Strict-Transport-Security among them" "$OWN" '[Ss]trict-[Tt]ransport-[Ss]ecurity"; "max-age=600"'
expect "  ...and nosniff still" "$OWN" '[Xx]-[Cc]ontent-[Tt]ype-[Oo]ptions"; "nosniff"'
expect "  ...where the gateway sends its own in its place" "$(hdr strict-transport-security)" '^max-age=[0-9]+'
expect "  ...and not the _headers file itself" "$(fetched "$SHL/_headers") $(hdr x-ic-git-path)" '^200 [0-9]+ 200.html$'
expect "  ...the script it already held, whole" "$(fetched "$SHL/main.js") $(same_as "$GW/main.js")" '^200 6000000 same$'
HCYC=$(at_sh "$TEN" status --query | tr -d '_' | sed -n 's/.*cycles = \([0-9]*\).*/\1/p')
expect "the host says its cycles" "$HCYC" '^[0-9]+$'
HMEM=$(at_sh "$TEN" status --query | tr -d '_' | sed -n 's/.*memory = \([0-9]*\).*/\1/p')
ic "$OP" charge_rent_now >/dev/null
HCYC2=$(at_sh "$TEN" status --query | tr -d '_' | sed -n 's/.*cycles = \([0-9]*\).*/\1/p')
expect "  ...above its floor, not topped up" "$([ "$HCYC2" -le "$HCYC" ] && echo kept) $(rec_field top_ups_that_day) $(rec_field topped_up)" '^kept 0 0$'
expect "  ...and the tick ignored nothing the git canister answered" "$(flat "$(call "$OP" authority get_git_funding --query)")" 'site_hosts_failure = null'
echo "site host: copy of e2e-large ${H1_BYTES} bytes in ${H1_INSTR} instructions; git canister cycles ${GIT_CYC0} -> ${GIT_CYC1}; host held ${HCYC} cycles, memory ${HMEM} bytes"
# The host stays on: "a site host, upgraded" below upgrades it, and then
# turns it off.

section "approval-gated deploy and announce"
if [ -n "$NAMES_WASM" ]; then
  (cd "$WORK" && dfx canister create names --identity "$OP" --no-wallet --with-cycles 20000000000000 >/dev/null 2>&1)
  (cd "$WORK" && dfx canister install names --identity "$OP" --wasm "$NAMES_WASM" >/dev/null 2>&1)
  N=$(cd "$WORK" && dfx canister id names)
  call "$OP" names add_deployer "(principal \"$A\")" >/dev/null
  expect "names hook configured" "$(ic "$OP" names_set_config "(\"$N\", \"solo\")")" 'Ok'
fi
APP=$(ic "$TEN" create_app_canister '("e2e-app", 1_000_000_000_000 : nat64)' | sed -n 's/.*principal "\([^"]*\)".*/\1/p')
expect "app canister created" "$APP" '-cai$'
ic "$TEN" set_wasm_deploy '("e2e-app", "app", "app.wat")' >/dev/null
commit app.wat '(module (func (export "canister_query hello")))' app-v1
signed "$URL" >/dev/null || true
A1=$(git -C "$W" rev-parse HEAD)
expect "push held for approval" "$(ic "$TEN" get_deploy_status '("e2e-app")')" 'awaiting voter approval'
ic "$TEN" vote "(\"e2e-app\", \"$A1\", true)" >/dev/null
STATUS=
for _ in $(seq 1 30); do
  STATUS=$(ic "$TEN" get_deploy_status '("e2e-app")')
  echo "$STATUS" | grep -q 'ok = true' && break
  sleep 1
done
expect "approved: deployed" "$STATUS" 'ok = true'
WASM_SHA=$(echo "$STATUS" | sed -n 's/.*wasm_sha256 = "\([0-9a-f]*\)".*/\1/p')
expect "the IC's module hash is the deployed wasm's" "$(cd "$WORK" && dfx canister info "$APP" --identity "$OP" 2>&1)" "Module hash: 0x$WASM_SHA"
# The authority controls every repo's app canister, so the management
# canister would take an install into this one from any repo's deploy. A
# repo of another owner names it as its target: the config is taken (any
# id may be named), and the install is refused.
ic "$OP" create_repo '("e2e-thief")' >/dev/null
THIEF=$(ic "$OP" create_push_token '("e2e-thief", null, null)' | ok_text)
TW=$WORK/thief
git init -q -b main "$TW"
printf '(module (func (export "canister_query stolen")))\n' >"$TW/evil.wat"
git -C "$TW" add -A
git -C "$TW" -c user.name=E2E -c user.email=thief@local commit -qm evil
ic "$OP" set_wasm_deploy "(\"e2e-thief\", \"$APP\", \"evil.wat\")" >/dev/null
GIT_TERMINAL_PROMPT=0 git -C "$TW" push "http://ic:$THIEF@$HOST/e2e-thief.git" main >/dev/null 2>&1 || true
THIEVED=
for _ in $(seq 1 30); do
  THIEVED=$(ic "$OP" get_deploy_status '("e2e-thief")')
  echo "$THIEVED" | grep -q 'refused' && break
  sleep 1
done
expect "another owner's repo naming the app canister: its install is refused" "$THIEVED" "refused: .* is e2e-app.{1,3}s app canister.*not e2e-thief"
expect "  ...by deploy_now too" "$(ic "$OP" deploy_now '("e2e-thief")')" "refused: .* is e2e-app.{1,3}s app canister.*not e2e-thief"
expect "  ...and the app canister keeps its module" "$(cd "$WORK" && dfx canister info "$APP" --identity "$OP" 2>&1)" "Module hash: 0x$WASM_SHA"
# A build that cannot finish is its own repo's failed deploy, and no other
# repo's: a source nested far past what the compiler's stack holds is
# refused as a build error, and the job behind it in the queue still runs.
# (Before the compiler bounded its nesting the build trapped, the trap
# put the job back at the head of the queue, and nothing deployed again.)
ic "$OP" create_repo '("e2e-deep")' >/dev/null
DEEP=$(ic "$OP" create_push_token '("e2e-deep", null, null)' | ok_text)
DW=$WORK/deep
git init -q -b main "$DW"
python3 -c 'n = 200000; print("fn f() = " + "(" * n + "1" + ")" * n + ";")' >"$DW/deep.lang"
git -C "$DW" add -A
git -C "$DW" -c user.name=E2E -c user.email=deep@local commit -qm deep
ic "$OP" set_wasm_deploy "(\"e2e-deep\", \"$APP\", \"deep.lang\")" >/dev/null
GIT_TERMINAL_PROMPT=0 git -C "$DW" push "http://ic:$DEEP@$HOST/e2e-deep.git" main >/dev/null 2>&1 || true
printf '(module (func (export "canister_query again")))\n' >"$TW/evil.wat"
git -C "$TW" -c user.name=E2E -c user.email=thief@local commit -qam evil-2
T2=$(git -C "$TW" rev-parse HEAD)
GIT_TERMINAL_PROMPT=0 git -C "$TW" push "http://ic:$THIEF@$HOST/e2e-thief.git" main >/dev/null 2>&1 || true
DEEPST=
for _ in $(seq 1 30); do
  DEEPST=$(flat "$(ic "$OP" get_deploy_status '("e2e-deep")')")
  echo "$DEEPST" | grep -q "$DEEP_OUTCOME" && break
  sleep 1
done
expect "a source nested past the compiler's stack: a failed deploy" "$DEEPST" "ok = false.*$DEEP_OUTCOME|$DEEP_OUTCOME.*ok = false"
for _ in $(seq 1 30); do
  THIEVED=$(flat "$(ic "$OP" get_deploy_status '("e2e-thief")')")
  echo "$THIEVED" | grep -qE "$T2.*refused|refused.*$T2" && break
  sleep 1
done
expect "  ...and the job queued behind it still runs" "$THIEVED" "$T2.*refused|refused.*$T2"
if [ -n "$NAMES_WASM" ]; then
  expect "announced" "$STATUS" 'announced as solo/e2e-app'
  REC=$(call "$OP" names get_record '("solo/e2e-app")' --query)
  expect "  ...record names the commit" "$REC" "\"commit\"; \"$A1\""
  expect "  ...and the module hash" "$REC" "\"$WASM_SHA\""
fi

section "objections"
# An objection counts -1 with a reason: a commit passes when approvals minus
# objections reach the threshold (docs/TENANCY.md, "Votes"). The site and the
# app are on $A1; the tenant is the only voter so far, with 1 required.
P1=$(dfx identity get-principal --identity "$V1")
# A transfer is an offer: nothing moves until the one named takes it. On
# a repo of its own, since a transfer revokes the old owner's push tokens.
expect "a repo to hand over" "$(ic "$TEN" create_repo '("e2e-offer")')" 'Ok'
# Served, so that its next owner, another account, can be shown what a
# held domain is to it (below).
ic "$TEN" set_site '("e2e-offer", "")' >/dev/null
# With an app canister, if the tenant's balance still holds one: its
# controllers follow the repo to the new owner (docs/TENANCY.md, Roles).
OFFER_OUT=$(ic "$TEN" create_app_canister '("e2e-offer", 1_000_000_000_000 : nat64)')
OFFER_APP=$(printf '%s' "$OFFER_OUT" | sed -n 's/.*principal "\([^"]*\)".*/\1/p')
[ -n "$OFFER_APP" ] || printf 'NOTE  no app canister for e2e-offer, its handover is not checked: %s\n' "$(flat "$OFFER_OUT" | cut -c1-200)"
expect "owner: a transfer is offered" "$(ic "$TEN" transfer_repo "(\"e2e-offer\", principal \"$P1\")")" 'Ok'
INFO=$(ic "$OP" get_repo_info '("e2e-offer")')
expect "  ...the owner is who it was" "$INFO" "owner = opt principal \"$T\""
expect "  ...and the offer shows" "$INFO" "pending_owner = opt principal \"$P1\""
expect "  ...in /api too" "$(curl -s "http://$AHOST/api/e2e-offer/info")" "\"pending_owner\":\"$P1\""
expect "another principal cannot take it" "$(ic "$OP" accept_transfer '("e2e-offer")')" 'is not offered to'
expect "the one it was offered to declines" "$(ic "$V1" cancel_transfer '("e2e-offer")')" 'Ok'
expect "  ...and can no longer take it" "$(ic "$V1" accept_transfer '("e2e-offer")')" 'has no part in a repo named e2e-offer'
ic "$TEN" transfer_repo "(\"e2e-offer\", principal \"$P1\")" >/dev/null
expect "offered again and taken" "$(ic "$V1" accept_transfer '("e2e-offer")')" 'Ok'
expect "  ...the new owner owns it" "$(ic "$OP" get_repo_info '("e2e-offer")')" "owner = opt principal \"$P1\""
if [ -n "$OFFER_APP" ]; then
  INFO=$(flat "$(cd "$WORK" && dfx canister info "$OFFER_APP" --identity "$OP" 2>&1)")
  expect "  ...and controls its app canister, with ic-git" "$INFO" "Controllers:.*$P1"
  expect "  ...ic-git still one" "$INFO" "Controllers:.*$A"
  refuse "  ...the old owner no longer" "$INFO" "$T"
  expect "  ...nothing is left to finish" "$(ic "$V1" accept_transfer '("e2e-offer")')" 'is not offered to'
fi
expect "  ...and the old one administers nothing" "$(ic "$TEN" set_required_votes '("e2e-offer", 0 : nat32)')" 'has no part in a repo named e2e-offer'
# A held domain is not another account's to take by its DNS proof, nor is
# a name under it: the proof says who holds the DNS today, which whoever
# took it over does (docs/TENANCY.md, "Custom domains"). e2e-app, the
# tenant's, holds app.example; e2e-offer is now another account's. The
# refusal comes before any lookup, and before the fee: this account
# holds nothing.
cp "$DNS_RECORDS" "$WORK/dns-before-rule"
dns '{"a": {"_ic-git.app.example": ["e2e-offer"], "_ic-git.x.app.example": ["e2e-offer"]}, "b": {"_ic-git.app.example": ["e2e-offer"], "_ic-git.x.app.example": ["e2e-offer"]}}'
: >"$DNS_ASKED"
expect "whose a domain is: its holder" "$(flat "$(call "$OP" git get_domain_site '("app.example")' --query)")" 'repo = opt "e2e-app"'
expect "  ...and of a name under it, the held domain above" "$(flat "$(call "$OP" git get_domain_site '("x.app.example")' --query)")" 'repo = null.*domain = "app.example"|domain = "app.example".*repo = null'
expect "another account's site is refused a held domain, its proof or not" "$(ic "$V1" set_site_domains '("e2e-offer", vec { "app.example" })')" 'app.example.{1,2} is held by e2e-app, a site of another account'
expect "  ...and a name under it" "$(ic "$V1" set_site_domains '("e2e-offer", vec { "x.app.example" })')" 'x.app.example.{1,2} is under .{1,2}app.example.{1,2}, which e2e-app holds'
expect "  ...with nothing looked up" "$(wc -c <"$DNS_ASKED" | tr -d ' ')" '^0$'
expect "  ...and the holder keeps it" "$(flat "$(ic "$TEN" get_site '("e2e-app")' --query)")" 'domains = vec \{ "app.example" \}'
expect "an operator names the name under it for that site, with its proof" "$(ic "$OP" set_site_domains '("e2e-offer", vec { "x.app.example" })')" 'Ok'
expect "  ...and takes it off again" "$(ic "$OP" set_site_domains '("e2e-offer", vec {})')" 'Ok'
cp "$WORK/dns-before-rule" "$DNS_RECORDS"
P2=$(dfx identity get-principal --identity "$V2")
ic "$TEN" add_member "(\"e2e-app\", principal \"$P1\", \"voter\")" >/dev/null
ic "$TEN" add_member "(\"e2e-app\", principal \"$P2\", \"voter\")" >/dev/null
# A voter has a part in the repo, so the filter takes the call and the
# method refuses it: the repo is not theirs to administer.
expect "a voter may not name the domains" "$(ic "$V1" set_site_domains '("e2e-app", vec { "app.example" })')" 'does not own'
commit app.wat '(module (func (export "canister_query hello")) (func (export "canister_query hi")))' app-v2
signed "$URL" >/dev/null || true
A2=$(git -C "$W" rev-parse HEAD)
expect "an objection without a reason is refused" "$(ic "$V1" cast_ballot "(\"e2e-app\", \"$A2\", variant { Object }, null)")" 'needs a reason'
expect "  ...and a blank one" "$(ic "$V1" cast_ballot "(\"e2e-app\", \"$A2\", variant { Object }, opt \"  \")")" 'needs a reason'
OUT=$(ic "$V1" cast_ballot "(\"e2e-app\", \"$A2\", variant { Object }, opt \"the second export is untested\")")
expect "objection recorded" "$OUT" 'objections = 1'
expect "  ...nothing approved" "$OUT" 'approvals = 0'
OUT=$(ic "$TEN" vote "(\"e2e-app\", \"$A2\", true)")
expect "one approval over one objection: 1 of 1 by the old count" "$OUT" 'Ok = record \{ 1 : nat32; 1 : nat32 \}'
expect "  ...but held: net 0" "$(ic "$TEN" get_deploy_status '("e2e-app")')" 'awaiting voter approval'
expect "  ...and the site stays on the commit before it" "$(served)" "^200 $A1"
VOTES=$(curl -s "http://$AHOST/api/e2e-app/votes/$A2")
expect "/api votes: the objection with its reason" "$VOTES" '"decision":"object","approve":false,"reason":"the second export is untested"'
expect "  ...and the count" "$VOTES" '"approvals":1,"objections":1,"required":1,"reached":false'
# The wallet's consent message for an objection names the reason: OISY shows
# it to the signer. The encoded argument comes from the codec vectors.
ARG=$(cd "$ROOT" && cargo test -q -p authority_canister --test candid_vectors -- --nocapture 2>/dev/null | awk '$1 == "args:cast_ballot_object" { print $2 }' | sed 's/../\\&/g')
CONSENT=$(ic anonymous icrc21_canister_call_consent_message "(record { method = \"cast_ballot\"; arg = blob \"$ARG\"; user_preferences = record { metadata = record { language = \"en\"; utc_offset_minutes = null }; device_spec = null } })")
expect "consent message: an objection, with its reason" "$CONSENT" 'Object to commit 0123456789abcdef0123456789abcdef01234567 in .*Reason: skips the migration'
OUT=$(ic "$V2" cast_ballot "(\"e2e-app\", \"$A2\", variant { Approve }, null)")
expect "a second approval outweighs the objection" "$OUT" 'reached = true'
for _ in $(seq 1 30); do
  STATUS=$(ic "$TEN" get_deploy_status '("e2e-app")')
  echo "$STATUS" | grep -q "$A2" && echo "$STATUS" | grep -q 'ok = true' && break
  sleep 1
done
expect "  ...and it deploys" "$(printf '%s' "$STATUS" | tr '\n' ' ')" "ok = true.*commit = \"$A2\""
expect "  ...and is served" "$(served)" "^200 $A2"
# An objection after the deploy drops the commit below the threshold: the
# site rolls back to the approved commit before it, and so does the app,
# the same way a withdrawn approval does.
ic "$V2" cast_ballot "(\"e2e-app\", \"$A2\", variant { Object }, opt \"regressed in production\")" >/dev/null
expect "an objection after the deploy rolls the site back" "$(served)" "^200 $A1"
for _ in $(seq 1 30); do
  STATUS=$(ic "$TEN" get_deploy_status '("e2e-app")')
  echo "$STATUS" | grep -q "$A1" && echo "$STATUS" | grep -q 'ok = true' && break
  sleep 1
done
expect "  ...and the app" "$(printf '%s' "$STATUS" | tr '\n' ' ')" "ok = true.*commit = \"$A1\""
expect "  ...two objections on record" "$(curl -s "http://$AHOST/api/e2e-app/votes/$A2")" '"objections":2'
FEED=$(curl -s -D "$WORK/feed.h" "http://$AHOST/feed/e2e-app")
expect "the repo's feed is Atom" "$(cat "$WORK/feed.h")" 'application/atom\+xml'
expect "  ...with the push awaiting votes" "$(flat "$FEED")" "<category term=\"awaiting\"/>.*$A2 on refs/heads/main needs"
expect "  ...the objection with its reason" "$(flat "$FEED")" 'object commit.*Reason: regressed in production'
expect "  ...the threshold reached" "$FEED" '<category term="reached"/>'
expect "  ...and the deploy" "$(flat "$FEED")" "deployed to.*<category term=\"deployed\"/>"
expect "  ...newest first: the rollback deploy" "$(printf '%s' "$FEED" | grep -n '<category' | head -1)" 'deployed'
expect "a feed for a repo that does not exist is a 404" "$(curl -s -o /dev/null -w '%{http_code}' "http://$AHOST/feed/no-such-repo")" '^404$'
# Withdrawing both (a rejection weighs nothing) approves it again.
ic "$V1" cast_ballot "(\"e2e-app\", \"$A2\", variant { Reject }, null)" >/dev/null
ic "$V2" cast_ballot "(\"e2e-app\", \"$A2\", variant { Reject }, null)" >/dev/null
expect "objections withdrawn: served again" "$(served)" "^200 $A2"
# Let the app's re-deploy finish before the canister is upgraded underneath it.
for _ in $(seq 1 30); do
  STATUS=$(ic "$TEN" get_deploy_status '("e2e-app")')
  echo "$STATUS" | grep -q "$A2" && echo "$STATUS" | grep -q 'ok = true' && break
  sleep 1
done
expect "  ...and deployed again" "$(printf '%s' "$STATUS" | tr '\n' ' ')" "ok = true.*commit = \"$A2\""

section "governed backend"
# docs/GOVERNANCE.md, section 2. Governing hands the app canister to ic-git
# alone and locks the policy: the owner's direct changes to it are refused,
# and every such change is a ballot under the current K of N.
INFO=$(cd "$WORK" && dfx canister info "$APP" --identity "$OP" 2>&1)
expect "before: the owner and ic-git control the app canister" "$(flat "$INFO")" "Controllers:.*$T"
expect "a voter cannot govern" "$(ic "$V1" govern_app_canister '("e2e-app")')" 'only the owner'
# A governed repo deploys committed .wasm only (docs/CANISTER_SPLIT.md,
# phase 2 step 3): nothing compiled here reaches a governed backend.
expect "governing while the config compiles app.wat is refused" "$(ic "$TEN" govern_app_canister '("e2e-app")')" '.wasm only.*app.wat'
expect "  ...the canister is untouched" "$(flat "$(cd "$WORK" && dfx canister info "$APP" --identity "$OP" 2>&1)")" "Controllers:.*$T"
ic "$TEN" set_wasm_deploy '("e2e-app", "app", "app.wasm")' >/dev/null
expect "the owner governs" "$(ic "$TEN" govern_app_canister '("e2e-app")')" "Ok = principal \"$APP\""
INFO=$(cd "$WORK" && dfx canister info "$APP" --identity "$OP" 2>&1)
expect "after: ic-git is the only controller" "$(flat "$INFO")" "Controllers: $A *Module"
refuse "  ...the owner is gone" "$INFO" "$T"
expect "governing twice is refused" "$(ic "$TEN" govern_app_canister '("e2e-app")')" 'already governed'
expect "/api info says governed" "$(curl -s "http://$AHOST/api/e2e-app/info")" '"governed":true'
expect "owner: required votes locked" "$(ic "$TEN" set_required_votes '("e2e-app", 0 : nat32)')" 'propose_policy_change'
expect "owner: voters locked" "$(ic "$TEN" add_member "(\"e2e-app\", principal \"$P1\", \"writer\")")" 'propose_policy_change'
expect "owner: removing a voter locked" "$(ic "$TEN" remove_member "(\"e2e-app\", principal \"$P1\")")" 'propose_policy_change'
expect "owner: transfer locked" "$(ic "$TEN" transfer_repo "(\"e2e-app\", principal \"$P1\")")" 'propose_policy_change'
expect "owner: deploy config locked" "$(ic "$TEN" set_wasm_deploy '("e2e-app", "app", "other.wat")')" 'propose_policy_change'
expect "owner: EVM deploy config locked" "$(ic "$TEN" set_evm_deploy '("e2e-app", "token.hex", 3000000 : nat64)')" 'propose_policy_change \(EvmDeploy\)'
expect "owner: install mode locked" "$(ic "$TEN" set_deploy_mode '("e2e-app", "reinstall")')" 'propose_policy_change'
expect "owner: site root locked" "$(ic "$TEN" set_site '("e2e-app", "site")')" 'propose_policy_change \(SiteRoot\)'
expect "the site root by vote: applied under K = 1" "$(flat "$(ic "$V1" propose_policy_change '("e2e-app", variant { SiteRoot = record { root = "site" } }, variant { Approve }, null)')")" 'reached = true'
refuse "  ...and not left pending" "$(curl -s "http://$AHOST/api/e2e-app/proposals")" '"SiteRoot"'
OPP=$(dfx identity get-principal --identity "$OP")
expect "writers are still the owner's to manage" "$(ic "$TEN" add_member "(\"e2e-app\", principal \"$OPP\", \"writer\")")" 'Ok'
ic "$TEN" remove_member "(\"e2e-app\", principal \"$OPP\")" >/dev/null
# The owner's seat is not the votes' to hand on alone: under K = 1 a
# voter's own ballot reaches any change, and a Transfer waits for the owner.
expect "a voter's Transfer to themself has its vote and waits for the owner" "$(flat "$(ic "$V1" propose_policy_change "(\"e2e-app\", variant { Transfer = record { new_owner = principal \"$P1\" } }, variant { Approve }, null)")")" 'reached = false'
expect "  ...listed as not reached" "$(curl -s "http://$AHOST/api/e2e-app/proposals")" '"approvals":1,"objections":0,"required":1,"reached":false'
refuse "  ...nothing is offered" "$(curl -s "http://$AHOST/api/e2e-app/info")" '"pending_owner":"'
expect "  ...and nothing is theirs to take" "$(ic "$V1" accept_transfer '("e2e-app")')" 'is not offered to'
expect "with the owner's approval the offer is made" "$(flat "$(ic "$TEN" propose_policy_change "(\"e2e-app\", variant { Transfer = record { new_owner = principal \"$P1\" } }, variant { Approve }, null)")")" 'reached = true'
expect "  ...and shows" "$(curl -s "http://$AHOST/api/e2e-app/info")" "\"pending_owner\":\"$P1\""
expect "a Transfer naming the owner withdraws it on one vote" "$(flat "$(ic "$V2" propose_policy_change "(\"e2e-app\", variant { Transfer = record { new_owner = principal \"$T\" } }, variant { Approve }, null)")")" 'reached = true'
refuse "  ...the offer is gone" "$(curl -s "http://$AHOST/api/e2e-app/info")" '"pending_owner":"'
# Policy changes by vote. K is 1 of 3, so the proposer's approval applies.
expect "required votes 1 -> 2 by vote: applied at once under K = 1" "$(flat "$(ic "$TEN" propose_policy_change '("e2e-app", variant { RequiredVotes = record { k = 2 : nat32 } }, variant { Approve }, null)')")" 'reached = true'
expect "  ...and in effect" "$(curl -s "http://$AHOST/api/e2e-app/info")" '"required_votes":2'
expect "a compiled source is refused before any ballot" "$(ic "$TEN" propose_policy_change "(\"e2e-app\", variant { WasmDeploy = record { target = \"$APP\"; source_path = \"app.wat\" } }, variant { Approve }, null)")" '.wasm only'
expect "k = 0 is refused before any ballot" "$(ic "$TEN" propose_policy_change '("e2e-app", variant { RequiredVotes = record { k = 0 : nat32 } }, variant { Approve }, null)')" 'at least one required vote'
# Under K = 2 a change waits, is listed with its count, and an objection holds it.
expect "lowering back to 1 waits for a second approval" "$(flat "$(ic "$V1" propose_policy_change '("e2e-app", variant { RequiredVotes = record { k = 1 : nat32 } }, variant { Approve }, null)')")" 'reached = false'
PROPS=$(curl -s "http://$AHOST/api/e2e-app/proposals")
expect "/api proposals lists it" "$PROPS" '"change":\{"RequiredVotes":\{"k":1\}\}'
expect "  ...with the count" "$PROPS" '"approvals":1,"objections":0,"required":2,"reached":false'
expect "an objection with a reason holds it" "$(flat "$(ic "$V2" propose_policy_change '("e2e-app", variant { RequiredVotes = record { k = 1 : nat32 } }, variant { Object }, opt "two sets of eyes on the backend")')")" 'objections = 1'
expect "  ...the reason is in the API" "$(curl -s "http://$AHOST/api/e2e-app/proposals")" '"reason":"two sets of eyes on the backend"'
expect "  ...and the owner's approval does not outweigh it (2 - 1 < 2)" "$(flat "$(ic "$TEN" propose_policy_change '("e2e-app", variant { RequiredVotes = record { k = 1 : nat32 } }, variant { Approve }, null)')")" 'reached = false'
expect "still 2 required" "$(curl -s "http://$AHOST/api/e2e-app/info")" '"required_votes":2'
# The governed canister still deploys approved commits, and only those.
# A committed module, (module (func (export "canister_query hey"))), as bytes.
printf '\x00\x61\x73\x6d\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00\x03\x02\x01\x00\x07\x16\x01\x12canister_query hey\x00\x00\x0a\x04\x01\x02\x00\x0b' >"$W/app.wasm"
git -C "$W" add -A
git -C "$W" commit -qm app-v3
signed "$URL" >/dev/null || true
A3=$(git -C "$W" rev-parse HEAD)
ic "$TEN" cast_ballot "(\"e2e-app\", \"$A3\", variant { Approve }, null)" >/dev/null
expect "one of two approvals: held" "$(ic "$TEN" get_deploy_status '("e2e-app")')" 'awaiting voter approval'
ic "$V1" cast_ballot "(\"e2e-app\", \"$A3\", variant { Approve }, null)" >/dev/null
for _ in $(seq 1 30); do
  STATUS=$(ic "$TEN" get_deploy_status '("e2e-app")')
  echo "$STATUS" | grep -q "$A3" && echo "$STATUS" | grep -q 'ok = true' && break
  sleep 1
done
expect "two approvals: the governed canister is upgraded" "$(flat "$STATUS")" "ok = true.*commit = \"$A3\""
WASM_SHA=$(echo "$STATUS" | sed -n 's/.*wasm_sha256 = "\([0-9a-f]*\)".*/\1/p')
expect "  ...to the module the status names" "$(cd "$WORK" && dfx canister info "$APP" --identity "$OP" 2>&1)" "Module hash: 0x$WASM_SHA"
refuse "  ...no app record here: no registry on this network" "$STATUS" 'app record'
expect "  ...and served" "$(served)" "^200 $A3"
# A ballot is on a commit of the repo: another repo's, which the store
# holds as well, is not one.
expect "a ballot on another repo's commit is refused" "$(ic "$TEN" cast_ballot "(\"e2e-app\", \"$T2\", variant { Approve }, null)")" 'no such commit in e2e-app'
# A module larger than a message (docs/CANISTER_SPLIT.md, step 12b): the
# job crosses to the authority in chunks, and deploy_now's job comes back
# the same way. A valid module: the header and one custom section of
# 1,200,000 zero bytes (section size 1,200,004 as LEB128: 84 9f 49).
{ printf '\x00\x61\x73\x6d\x01\x00\x00\x00\x00\x84\x9f\x49\x03pad'; head -c 1200000 /dev/zero; } >"$W/app.wasm"
git -C "$W" add -A
git -C "$W" commit -qm app-v4
BAL=$(ten_balance)
signed "$URL" >/dev/null || true
A4=$(git -C "$W" rev-parse HEAD)
expect "a module past the message limit: pushed, held" "$(ic "$TEN" get_deploy_status '("e2e-app")')" 'awaiting voter approval'
# The push pays to carry its tip's deploy job, built once the tip is
# approved: 5K cycles a byte of the module and its proof, 6B for its
# 1.2 MB, though it stores a few kilobytes (until 2026-12 it paid for
# those alone, about 0.1B).
expect "  ...and paid for carrying its job, the module's 1.2 MB" "$(PAID=$((BAL - $(ten_balance))); [ "$PAID" -gt 6000000000 ] && [ "$PAID" -lt 7000000000 ] && echo "paid $PAID")" '^paid '
ic "$TEN" cast_ballot "(\"e2e-app\", \"$A4\", variant { Approve }, null)" >/dev/null
ic "$V1" cast_ballot "(\"e2e-app\", \"$A4\", variant { Approve }, null)" >/dev/null
# The job crosses in chunks and the drain runs on a timer, so the status
# passes through "awaiting voter approval" and "deploying" on its way to
# an outcome: wait for one.
for _ in $(seq 1 30); do
  STATUS=$(flat "$(ic "$TEN" get_deploy_status '("e2e-app")')")
  echo "$STATUS" | grep -q "$A4" && ! echo "$STATUS" | grep -qE 'message = "(deploying|awaiting voter approval)' && break
  sleep 1
done
expect "  ...approved: its job crossed and it is installed" "$STATUS" "ok = true.*commit = \"$A4\""
WASM_SHA=$(echo "$STATUS" | sed -n 's/.*wasm_sha256 = "\([0-9a-f]*\)".*/\1/p')
expect "  ...the IC reports it" "$(cd "$WORK" && dfx canister info "$APP" --identity "$OP" 2>&1)" "Module hash: 0x${WASM_SHA:-none}"
expect "deploy_now installs the release commit again (its job in a staged reply)" "$(flat "$(ic "$TEN" deploy_now '("e2e-app")')")" "ok = true.*commit = \"$A4\""
expect "  ...a voter cannot" "$(ic "$V1" deploy_now '("e2e-app")')" 'does not own'
# A deploy config change by vote (K = 2): applied when the second approval lands.
ic "$V1" propose_policy_change '("e2e-app", variant { DeployMode = record { mode = "reinstall" } }, variant { Approve }, null)' >/dev/null
expect "install mode unchanged after one approval" "$(ic "$TEN" get_deploy_config '("e2e-app")')" 'upgrade'
expect "second approval applies the deploy config change" "$(flat "$(ic "$V2" propose_policy_change '("e2e-app", variant { DeployMode = record { mode = "reinstall" } }, variant { Approve }, null)')")" 'reached = true'
expect "  ...install mode is now reinstall" "$(ic "$TEN" get_deploy_config '("e2e-app")')" 'reinstall'
# Back to upgrade the same way, so the rest of the run keeps its state.
ic "$V1" propose_policy_change '("e2e-app", variant { DeployMode = record { mode = "upgrade" } }, variant { Approve }, null)' >/dev/null
ic "$V2" propose_policy_change '("e2e-app", variant { DeployMode = record { mode = "upgrade" } }, variant { Approve }, null)' >/dev/null
expect "  ...and back to upgrade" "$(ic "$TEN" get_deploy_config '("e2e-app")')" 'upgrade'

# The governor's calls, to the governor $GOVN names (a dfx name).
gov() { local who=$1; shift; call "$who" "$GOVN" "$@"; }
# Stage MODULE for proposal ID in 512 KiB chunks, as blob arguments in files,
# each at its offset; a call that fails is retried (a resent chunk is a no-op).
stage() {
  local who=$1 id=$2 file=$3 part last= off=0 try
  rm -rf "$WORK/chunks"; mkdir "$WORK/chunks"
  split -b 524288 "$file" "$WORK/chunks/c."
  for part in "$WORK/chunks"/c.*; do
    printf '(%s : nat64, %s : nat64, blob "%s")' "$id" "$off" "$(od -An -v -tx1 "$part" | tr -d ' \n' | sed 's/../\\&/g')" >"$part.arg"
    for try in 1 2 3; do
      last=$(gov "$who" stage --argument-file "$part.arg")
      printf '%s' "$last" | grep -q 'Ok = record' && break
    done
    off=$((off + $(wc -c <"$part")))
  done
  printf '%s' "$last"
}
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
COMMIT=$(git -C "$ROOT" rev-parse HEAD)
upgrade_to() { printf '(variant { Upgrade = record { commit = "%s"; module_sha256 = "%s"; arg = blob "" } })' "$COMMIT" "$1"; }
# The same, installed into the target as it runs (docs/GOVERNOR.md,
# "Stopped for the install").
upgrade_running_to() { printf '(variant { Upgrade = record { commit = "%s"; module_sha256 = "%s"; arg = blob ""; running = opt true } })' "$COMMIT" "$1"; }
id_of() { sed -n 's/.*Ok = \([0-9_]*\) : nat64.*/\1/p' | tr -d _; }

section "pricing"
expect "the table names the git canister's floor" "$(ic "$OP" get_pricing --query)" 'git_canister_floor = opt \(1_000_000_000_000 : nat64\)'
expect "  ...and /api/pricing reports it" "$(curl -s "http://$AHOST/api/pricing")" '"git_canister_floor":1000000000000'
# The whole table, with the git canister's floor as given.
pricing() { printf '(record { create_repo = 1000000000 : nat64; push_base = 100000000 : nat64; push_per_byte = 5000 : nat64; rent_per_byte_year = 5000 : nat64; evm_action = 50000000000 : nat64; ic_deploy = 5000000000 : nat64; git_canister_floor = opt (%s : nat64) })' "$1"; }
expect "a tenant cannot retune it" "$(ic "$TEN" set_pricing "$(pricing 1)")" 'is not an operator'
# The table as it was before the floor: still taken, the floor the default.
ic "$OP" set_pricing '(record { create_repo = 1000000000 : nat64; push_base = 100000000 : nat64; push_per_byte = 5000 : nat64; rent_per_byte_year = 5000 : nat64; evm_action = 50000000000 : nat64; ic_deploy = 5000000000 : nat64 })' >/dev/null
expect "  ...and marks EVM gas up by the default, which it says" "$(ic "$OP" get_pricing --query)" 'gas_markup_bps = opt \(100 : nat32\)'
expect "a gas markup over 100% is refused" "$(ic "$OP" set_pricing '(record { create_repo = 1000000000 : nat64; push_base = 100000000 : nat64; push_per_byte = 5000 : nat64; rent_per_byte_year = 5000 : nat64; evm_action = 50000000000 : nat64; ic_deploy = 5000000000 : nat64; gas_markup_bps = opt (10001 : nat32) })')" 'in basis points'
expect "  ...and the markup in force is kept" "$(ic "$OP" get_pricing --query)" 'gas_markup_bps = opt \(100 : nat32\)'
expect "a float whose floor is over its target is refused" "$(ic "$OP" set_pricing '(record { create_repo = 1000000000 : nat64; push_base = 100000000 : nat64; push_per_byte = 5000 : nat64; rent_per_byte_year = 5000 : nat64; evm_action = 50000000000 : nat64; ic_deploy = 5000000000 : nat64; float_target_txs = opt (10 : nat32); float_floor_txs = opt (11 : nat32) })')" 'at most its target'
PRICES=$(ic "$OP" get_pricing --query | tr -d ' \n')
expect "  ...and the float is sized in transactions, by default" "$PRICES" 'float_target_txs=opt\(1_000:nat32\)'
expect "  ...with its floor" "$PRICES" 'float_floor_txs=opt\(500:nat32\)'
expect "  ...and its margin over open holds" "$PRICES" 'float_margin_txs=opt\(10:nat32\)'
expect "an owner is charged at most 2T of push fees an hour, by default" "$PRICES" 'push_fees_per_hour=opt\(2_000_000_000_000:nat64\)'
expect "  ...and an allowance under the largest push is refused" "$(ic "$OP" set_pricing '(record { create_repo = 1000000000 : nat64; push_base = 100000000 : nat64; push_per_byte = 5000 : nat64; rent_per_byte_year = 5000 : nat64; evm_action = 50000000000 : nat64; ic_deploy = 5000000000 : nat64; push_fees_per_hour = opt (1000000000000 : nat64) })')" 'under the most one push can be charged'
expect "  ...and the allowance in force is kept" "$(ic "$OP" get_pricing --query)" 'push_fees_per_hour = opt \(2_000_000_000_000 : nat64\)'
# No chain is configured here, so the float has nothing to be read from.
expect "the float is read by anyone, and says there is no chain" "$(ic anonymous get_gas_float --query)" 'no EVM config'
expect "  ...as do the refills" "$(ic anonymous get_gas_refills --query)" 'no EVM config'
expect "a tenant may not run a refill" "$(ic "$TEN" gas_refill_now)" 'is not an operator'
expect "  ...and the operators' run says there is no chain to refill on" "$(ic "$OP" gas_refill_now)" 'no EVM config'
expect "a tenant may not pay for a fresh read of it" "$(ic "$TEN" gas_float_refresh)" 'is not an operator'
expect "a table without the floor keeps the default" "$(ic "$OP" get_pricing --query)" 'git_canister_floor = opt \(1_000_000_000_000 : nat64\)'

section "funding the git canister"
# docs/CANISTER_SPLIT.md, step 12d: what tenants paid for git-side work
# (pushes, rent) is the pool, and the rent timer sends the floor's worth
# across when the git canister is under the floor. The floor is raised past
# what the git canister holds and the tick run by hand.
bal() { call "$OP" git cycle_balance --query | sed -n 's/^(\([0-9_]*\) : nat64)$/\1/p' | tr -d _; }
# The funding record on one line, with the digit groups' underscores gone.
funding() { flat "$(call "$OP" authority get_git_funding --query)" | perl -pe 's/(?<=\d)_(?=\d)//g'; }
field() { printf '%s' "$1" | sed -n "s/.*$2 = \([0-9]*\) : nat64.*/\1/p"; }
FUND=$(funding)
expect "the pool holds the tenant's push fees" "$FUND" 'pool = [1-9][0-9]* : nat64'
expect "  ...nothing sent yet" "$FUND" 'sent = 0 : nat64.*last = null|last = null.*sent = 0 : nat64'
expect "  ...and it names the git canister" "$FUND" "git_canister = opt principal \"$G\""
POOL=$(field "$FUND" pool)
B0=$(bal)
expect "the git canister holds what it was created with" "$B0" '^[1-9][0-9]*$'
call "$OP" authority set_pricing "$(pricing 100000000000000)" >/dev/null
ic "$OP" charge_rent_now >/dev/null
FUND=$(funding)
SENT=$(field "$FUND" sent)
# The tick collects rent first, so a few cycles more than the pool read above.
expect "under the floor: the tick sent the whole pool" "$(( SENT >= POOL && SENT - POOL < 1000000 ))" '^1$'
expect "  ...the pool is empty" "$FUND" 'pool = 0 : nat64'
expect "  ...and the top-up is on record with what the git canister held" "$FUND" "last = opt record \{.*balance_before = opt \([0-9]+ : nat64\)"
B1=$(bal)
expect "  ...and the git canister holds more" "$(( B1 > B0 ))" '^1$'
ic "$OP" charge_rent_now >/dev/null
SENT2=$(field "$(funding)" sent)
expect "a second tick sends only the rent it just collected" "$(( SENT2 >= SENT && SENT2 - SENT < 1000000 ))" '^1$'
expect "a tenant cannot send the authority's own cycles" "$(ic "$TEN" top_up_git_canister '(1000000000000 : nat64)')" 'is not an operator'
expect "an operator can" "$(ic "$OP" top_up_git_canister '(1000000000000 : nat64)')" '^\(variant \{ Ok \}\)$'
B2=$(bal)
expect "  ...and the git canister holds about a T more" "$(( B2 - B1 > 900000000000 ))" '^1$'
FUND=$(funding)
expect "  ...on record, not from the pool" "$FUND" "sent = $(( SENT2 + 1000000000000 )) : nat64"
expect "  ...and not asked what it held" "$FUND" 'balance_before = null'
call "$OP" authority set_pricing "$(pricing 1000000000000)" >/dev/null

section "the store swept"
# What no ref of any repo reaches is erased, by an operator, on a frozen
# store (crates/git/src/sweep.rs): the files of the history e2e-reset
# left, with whatever else the sections above left unreached.
ROLDFILE=$(git -C "$RW" rev-parse "$ROLD2:f")
expect "a file of the replaced history is still read by its id" "$(ic anonymous get_object "(\"$ROLDFILE\")" --query)" 'opt blob'
expect "a tenant sweeps nothing" "$(ic "$TEN" sweep_objects)" 'is not an operator'
expect "nor an operator, of a store that moves" "$(ic "$OP" sweep_objects)" 'freeze first'
ic "$OP" freeze >/dev/null
SWEPT=
for _ in $(seq 40); do
  SWEPT=$(ic "$OP" sweep_objects)
  case "$SWEPT" in *'done = true'*) break ;; esac
done
ic "$OP" unfreeze >/dev/null
expect "swept, a page a call, to the end" "$(flat "$SWEPT")" 'done = true'
refuse "  ...and something was erased" "$(flat "$SWEPT")" 'erased = 0 '
expect "  ...the file of the replaced history with it" "$(ic anonymous get_object "(\"$ROLDFILE\")" --query)" '^\(null\)$'
for r in e2e-reset e2e-super e2e-app; do
  rm -rf "$WORK/swept-clone"
  git clone -q "http://$HOST/$r.git" "$WORK/swept-clone" 2>/dev/null || true
  expect "  ...and $r is cloned whole" "$(git -C "$WORK/swept-clone" fsck 2>&1; echo "fsck $?")" '^fsck 0$'
done
expect "  ...a site is served as before" "$(served | cut -c1-3)" '^200$'
echo swept >>"$RW/LICENSE"; git -C "$RW" commit -qam 'after the sweep'
expect "  ...and a push lands as before" "$(GIT_TERMINAL_PROMPT=0 git -C "$RW" push "$RURL" fresh:main 2>&1 || true)" 'fresh -> main'

section "the freeze and the copy (step 13)"
# docs/CANISTER_SPLIT.md, step 13: an operator freezes the git side, and
# what writes it is refused with a message naming the cut, uncharged;
# reads go on, and so do the authority's own decisions. A git canister
# that answers to this one is named as the importer, pulls every git-side
# record in pages, and digests its copy; the exporter's digest, stepped
# by hand, agrees. Then the thaw, and pushes again.
expect "not frozen" "$(ic "$OP" frozen --query)" '^\(false\)$'
expect "no export before the freeze" "$(ic "$OP" export_page '(null)')" 'freeze first'
expect "a tenant cannot freeze" "$(ic "$TEN" freeze)" 'is not an operator'
expect "an operator can" "$(ic "$OP" freeze)" 'Ok'
expect "  ...and the canister says so" "$(ic "$OP" frozen --query)" '^\(true\)$'
FROZEN_SITE=$(served)
SPENT0=$(ic "$TEN" get_account "(principal \"$T\")" | sed -n 's/.*spent = \([0-9_]*\).*/\1/p')
commit site/f.txt f while-frozen
expect "a push is refused, naming the cut" "$(signed "$URL")" 'remote: the git side is frozen.*step 16'
git -C "$W" reset -q --hard HEAD~1
expect "a token cannot be minted" "$(ic "$TEN" create_push_token '("e2e-app", null, null)')" 'frozen'
expect "a repo cannot be created" "$(ic "$TEN" create_repo '("while-frozen")')" 'frozen'
expect "a site config cannot change" "$(ic "$TEN" set_site '("e2e-super", "")')" 'frozen'
expect "  ...nor its domains" "$(ic "$TEN" set_site_domains '("e2e-app", vec { "app.example" })')" 'frozen'
expect "an operator cannot repair stored streams" "$(ic "$OP" restream_objects '(null)')" 'frozen'
expect "nothing was charged" "$(ic "$TEN" get_account "(principal \"$T\")")" "spent = $SPENT0 "
expect "the site still serves" "$(served)" "^${FROZEN_SITE%% *} ${FROZEN_SITE#* }"
expect "a fetch still works" "$(git ls-remote "http://$HOST/e2e-app.git" 2>&1)" 'refs/heads/main'
expect "the tokens are still listed" "$(ic "$TEN" list_push_tokens '("e2e-app")' | grep -c 'id =')" '^[1-9]'
expect "membership changes stay open" "$(ic "$TEN" add_member "(\"e2e-app\", principal \"$OPP\", \"writer\")")" 'Ok'
ic "$TEN" remove_member "(\"e2e-app\", principal \"$OPP\")" >/dev/null
# The copy: a git canister answering to this one, named as the importer.
(cd "$WORK" && dfx canister create copy --identity "$OP" --no-wallet --with-cycles 50000000000000 >/dev/null 2>&1)
(cd "$WORK" && dfx canister install copy --identity "$OP" --wasm "$GITC_WASM" --argument "(record { authority = principal \"$A\" })" >/dev/null 2>&1)
C=$(cd "$WORK" && dfx canister id copy)
expect "a stranger cannot read the export" "$(ic "$TEN" export_page '(null)')" 'is not an operator'
expect "the exporter cannot be its own importer" "$(ic "$OP" set_importer "(principal \"$G\")")" 'own importer'
expect "the copy must be frozen before it imports" "$(call "$OP" copy import_start "(principal \"$G\")")" 'freeze this canister first'
call "$OP" copy freeze >/dev/null
expect "  ...and cannot import from itself" "$(call "$OP" copy import_start "(principal \"$C\")")" 'itself'
# Not yet named: the first page is refused, and the import stops there.
call "$OP" copy import_start "(principal \"$G\")" >/dev/null
for _ in $(seq 1 30); do
  ST=$(flat "$(call "$OP" copy import_status --query)")
  echo "$ST" | grep -q 'running = false' && break
  sleep 1
done
expect "unnamed, the copy is refused the export, on record" "$ST" 'error = opt ".*operator or the named importer'
expect "the copy is named as the importer" "$(ic "$OP" set_importer "(principal \"$C\")")" 'Ok'
expect "  ...and the exporter says so" "$(ic "$OP" get_importer --query)" "principal \"$C\""
expect "the import resumes" "$(call "$OP" copy import_start "(principal \"$G\")")" 'Ok'
for _ in $(seq 1 120); do
  ST=$(flat "$(call "$OP" copy import_status --query)")
  echo "$ST" | grep -q 'running = false' && break
  sleep 1
done
expect "every page taken" "$ST" 'copied = true'
expect "  ...with no error" "$ST" 'error = null'
expect "  ...in pages" "$ST" 'pages = [1-9][0-9_]* : nat64'
expect "  ...and the copy's digest done" "$ST" 'done = true'
COPY_SHA=$(printf '%s' "$ST" | sed -n 's/.*sha256 = opt "\([0-9a-f]*\)".*/\1/p')
expect "  ...a sha256" "$COPY_SHA" '^[0-9a-f]{64}$'
D=
for _ in $(seq 1 200); do
  D=$(flat "$(ic "$OP" digest_step)")
  echo "$D" | grep -q 'done = true' && break
done
expect "the exporter's digest, stepped by an operator, is done" "$D" 'done = true'
expect "  ...and the two agree" "$D" "sha256 = opt \"$COPY_SHA\""
expect "  ...over the same count of records" "$(printf '%s' "$D" | sed -n 's/.*records = \([0-9_]*\).*/\1/p')" "^$(printf '%s' "$ST" | sed -n 's/.*records = \([0-9_]*\).*/\1/p')\$"
expect "  ...and the query says the same" "$(flat "$(ic "$OP" get_digest --query)")" "sha256 = opt \"$COPY_SHA\""
same() { if [ "$1" = "$2" ]; then echo same; else printf 'differ: %s | %s' "$1" "$2"; fi; }
expect "the copy lists the same repos" "$(same "$(call "$OP" copy list_repos --query)" "$(ic "$OP" list_repos --query)")" '^same$'
expect "  ...the same refs" "$(same "$(call "$OP" copy list_refs '("e2e-app")' --query)" "$(ic "$OP" list_refs '("e2e-app")' --query)")" '^same$'
expect "  ...the same objects" "$(same "$(call "$OP" copy get_object "(\"$A4\")" --query)" "$(ic "$OP" get_object "(\"$A4\")" --query)")" '^same$'
expect "  ...and a withdrawn commit is withdrawn in the copy" "$(call "$OP" copy get_object "(\"$ROLD2\")" --query)" '^\(null\)$'
expect "  ...the same push tokens" "$(same "$(call "$OP" copy list_push_tokens '("e2e-app")' --query)" "$(ic "$OP" list_push_tokens '("e2e-app")' --query)")" '^same$'
expect "  ...and the same site config" "$(same "$(call "$OP" copy get_site '("e2e-app")' --query)" "$(ic "$OP" get_site '("e2e-app")' --query)")" '^same$'
# The copy holds none of the mirrors, which the authority writes at the
# cut: until then it cannot tell a gated repo from an open one, and
# serves neither, rather than a tip the voters never approved.
expect "the copy serves no site until the authority writes its mirrors" "$(flat "$(curl -s -w ' %{http_code}' "http://$C.raw.localhost:$PORT/site/e2e-app/")")" 'has not yet said which commits.* 404$'
expect "the thaw" "$(ic "$OP" unfreeze)" 'Ok'
expect "  ...forgets the digest" "$(ic "$OP" get_digest --query)" '^\(null\)$'
commit site/f.txt f after-thaw
expect "  ...and pushes are taken again" "$(signed "$URL")" 'main -> main'
# The pushed commit awaits votes (K = 2); the upgrade below takes the site
# as it finds it. The copy stays frozen, as it would until the cut.

section "upgrade in place (same build)"
BEFORE=$(served)
# --upgrade-unchanged: dfx skips a module it finds installed, and
# post_upgrade would never run.
expect "the authority upgrades in place" "$( (cd "$WORK" && dfx canister install authority --mode upgrade --upgrade-unchanged --yes --identity "$OP" --wasm "$AUTH_WASM" 2>&1) && echo '<upgraded>' || true)" '<upgraded>$'
# The git canister is governed: its upgrade is a proposal (docs/GOVERNOR.md).
GOVN=gitgov
GITC_SHA=$(sha "$GITC_WASM")
UG=$(gov "$OP" propose "$(upgrade_to "$GITC_SHA")" | id_of)
expect "the git canister's upgrade is proposed to its governor" "$UG" '^[0-9]+$'
stage "$OP" "$UG" "$GITC_WASM" >/dev/null
UGOUT=$(flat "$(gov "$OP" vote "($UG : nat64, variant { Approve }, null)")")
expect "  ...and executed" "$UGOUT" "upgraded $G to $GITC_SHA"
expect "  ...the git canister stopped for the install" "$UGOUT" "\\(commit $COMMIT\\), stopped for the install"
# The new code asked the authority to publish ic-git#git: the authority
# read the module hash the IC holds for the git canister and found it the
# stated one (a mismatch would say so), and had no registry to publish to.
expect "  ...and the git canister's record went to the authority, which checked its module (no registry here)" "$UGOUT" 'record not published: no (EVM config|registry)'
GOVN=governor
expect "site unchanged" "$(served)" "^${BEFORE%% *} ${BEFORE#* }"
expect "  ...certified again, from stable memory" "$(nserved)" "^${BEFORE%% *} ${BEFORE#* }"
expect "  ...every site, in the upgrade's own message (none waits for the rebuild's timer)" "$(call "$OP" git sites_to_certify --query)" '^\(0 : nat64\)$'
expect "tokens kept" "$(ic "$TEN" list_push_tokens '("e2e-app")' | grep -c 'id =')" '^[1-9]'
expect "balance kept" "$(ic "$TEN" get_account "(principal \"$T\")")" 'deposited = [1-9]'
expect "push-cert still offered (the seed survived)" "$(curl -s "http://ic:$BOUND@$HOST/e2e-app.git/info/refs?service=git-receive-pack" | tr '\0' ' ')" 'push-cert='
commit site/e.txt e after-upgrade
expect "signed push after upgrade" "$(signed "$URL")" 'main -> main'

section "a site host, upgraded"
# docs/LARGE_SITES.md, section 1: after its own upgrade the git canister
# upgrades each site host to the module it carries, on a timer. The
# upgrade above carried the same module, so e2e-large's host was left as
# it was; here the git canister is upgraded to the build carrying
# another, and back.
host_installed() { at_sh "$TEN" status --query | sed -E 's/([0-9])_/\1/g' | sed -n 's/^ *installed = \([0-9]*\) : nat64;$/\1/p'; }
# Wait for the host to be installed again after $1 (ns).
host_reinstalled() { for _ in $(seq 120); do [ "$(host_installed)" -gt "$1" ] 2>/dev/null && return 0; sleep 1; done; return 1; }
carried() { ic "$TEN" site_host_module --query | sed -n 's/.*opt "\([0-9a-f]*\)".*/\1/p'; }
git_upgrade() {
  GOVN=gitgov
  local u; u=$(gov "$OP" propose "$(upgrade_to "$(sha "$1")")" | id_of)
  stage "$OP" "$u" "$1" >/dev/null
  flat "$(gov "$OP" vote "($u : nat64, variant { Approve }, null)")"
  GOVN=governor
}
OTHER=$GITC_VARIANT SAME=$GITC_WASM
I0=$(host_installed)
MOD0=$(carried)
expect "the site host is as it was installed, the same module carried" "$I0 $(host_field module)" "^$SH_INSTALLED $MOD0\$"
expect "the git canister upgraded to a build carrying another site host module" "$(git_upgrade "$OTHER")" 'upgraded'
refuse "  ...which it says" "$(carried)" "^($MOD0)?\$"
expect "  ...upgrades the site host to it" "$(host_reinstalled "$I0" && echo upgraded)" '^upgraded$'
expect "  ...as the IC reports" "$(flat "$(cd "$WORK" && dfx canister info "$SH" --identity "$OP" 2>&1 || true)")" "Module hash: 0x$(carried)"
expect "  ...and records" "$(host_field module) $(host_field error)" "^$(carried) null\$"
expect "  ...which serves the site still, every chunk certified" "$(fetched "$SHL/main.js") $(same_as "$GW/main.js")" '^200 6000000 same$'
expect "  ...with its headers" "$(fetched "$SHL/") $(hdr x-frame-options)" '^200 [0-9]+ DENY$'
I1=$(host_installed)
expect "and back" "$(git_upgrade "$SAME")" 'upgraded'
expect "  ...the site host with it" "$(host_reinstalled "$I1" && echo upgraded) $(carried) $(host_field module)" "^upgraded $MOD0 $MOD0\$"
expect "  ...serving" "$(fetched "$SHL/main.js") $(same_as "$GW/main.js")" '^200 6000000 same$'

section "a site host, turned off"
HCYC3=$(at_sh "$TEN" status --query | tr -d '_' | sed -n 's/.*cycles = \([0-9]*\).*/\1/p')
BAL_OFF=$(ten_balance)
expect "the owner turns it off" "$(ic "$TEN" set_site_host '("e2e-large", false)')" 'Ok = null'
BACK=$(( $(ten_balance) - BAL_OFF ))
expect "  ...its cycles back in the owner's balance" "$([ "$BACK" -gt 0 ] && [ "$BACK" -le "$HCYC3" ] && echo back)" '^back$'
# Credited as they arrived at the authority, up to what its record says
# the owner paid in, and once: off again is answered and credits nothing.
expect "  ...which the authority's record counts off what the owner paid in" "$(rec_field canister) $(rec_field paid)" "^null $((1500000000000 - BACK))\$"
expect "  ...turned off again, nothing more is credited" "$(ic "$TEN" set_site_host '("e2e-large", false)') $(( $(ten_balance) - BAL_OFF ))" "Ok = null.* $BACK\$"
expect "  ...and it is gone" "$(host_of) $(at_sh "$TEN" status --query | tr '\n' ' ')" '^\(null\) .*(not found|IC0301|does not exist|no Wasm module|deleted)'
expect "the site is still served by the git canister" "$(fetched "$LG/main.js") $(same_as "$GW/main.js")" '^200 6000000 same$'
expect "  ...and its domain too, listed there again" "$(curl -s "http://$HOST/.well-known/ic-domains")" 'large.example'
expect "  ...and served" "$(at_host large.example /)" '"X-Ic-Git-Path"; "index.html".*"IC-Certificate".*status_code = 200'
expect "the domain is given up" "$(ic "$TEN" set_site_domains '("e2e-large", vec {})')" 'Ok'
cp "$WORK/dns-before-host" "$DNS_RECORDS"
echo "site host: held ${HCYC3} cycles when turned off; ${BACK} returned"

section "an upgrade while a mirror write is pending"
# A mirror write the git canister has not taken stays marked, and the
# authority's post_upgrade leaves it to a timer: a call is refused in
# post_upgrade, so writing it there would trap the upgrade, and any
# tenant can keep a mark pending. A second pair, so the first stays
# governed: its git canister is handed to the operator, who stops it.
(cd "$WORK" && dfx canister create pending-auth --identity "$OP" --no-wallet --with-cycles 20000000000000 >/dev/null 2>&1)
(cd "$WORK" && dfx canister install pending-auth --identity "$OP" --wasm "$AUTH_WASM" >/dev/null 2>&1)
PA=$(cd "$WORK" && dfx canister id pending-auth)
(cd "$WORK" && dfx canister create pending-git --identity "$OP" --no-wallet --with-cycles 5000000000000 >/dev/null 2>&1)
(cd "$WORK" && dfx canister install pending-git --identity "$OP" --wasm "$GITC_WASM" --argument "(record { authority = principal \"$PA\" })" >/dev/null 2>&1)
PG=$(cd "$WORK" && dfx canister id pending-git)
(cd "$WORK" && dfx canister create pending-gov --identity "$OP" --no-wallet --with-cycles 5000000000000 >/dev/null 2>&1)
(cd "$WORK" && dfx canister install pending-gov --identity "$OP" --wasm "$GOV_WASM" \
  --argument "(record { target = principal \"$PG\"; approvers = vec { principal \"$OPP\" }; threshold = 1 : nat32; after_upgrade = opt \"registry_publish_canister\" })" >/dev/null 2>&1)
PGOV=$(cd "$WORK" && dfx canister id pending-gov)
(cd "$WORK" && dfx canister update-settings pending-gov --remove-controller "$OPP" --yes --identity "$OP" >/dev/null 2>&1)
(cd "$WORK" && dfx canister update-settings pending-git --set-controller "$PGOV" --yes --identity "$OP" >/dev/null 2>&1)
expect "a second authority names its git canister" "$(call "$OP" pending-auth set_git_canister "(principal \"$PG\")")" 'Ok'
expect "  ...and creates a repo there" "$(call "$OP" pending-auth create_repo '("pending-app")')" 'Ok'
PH=$(call "$OP" pending-gov propose "(variant { Handover = record { successor = principal \"$OPP\" } })" | id_of)
expect "  ...its git canister handed to the operator" "$(flat "$(call "$OP" pending-gov vote "($PH : nat64, variant { Approve }, null)")")" "is now controlled by $OPP alone"
(cd "$WORK" && dfx canister stop pending-git --identity "$OP" >/dev/null 2>&1)
call "$OP" pending-auth add_member "(\"pending-app\", principal \"$T\", \"writer\")" >/dev/null
expect "with the git canister stopped, a writer added leaves the push policy marked" "$(call "$OP" pending-auth get_mirrors_pending --query)" '"pending-app"'
PUP=$( (cd "$WORK" && dfx canister install pending-auth --mode upgrade --upgrade-unchanged --yes --identity "$OP" --wasm "$AUTH_WASM" 2>&1) && echo '<upgraded>' || true)
expect "the authority upgrades with the write still pending" "$PUP" '<upgraded>$'
expect "  ...and keeps the mark" "$(call "$OP" pending-auth get_mirrors_pending --query)" '"pending-app"'
(cd "$WORK" && dfx canister start pending-git --identity "$OP" >/dev/null 2>&1)
# The timer post_upgrade armed found the git canister stopped, so its
# retry comes RETRY_SECS (30) later.
for _ in $(seq 1 90); do
  PM=$(call "$OP" pending-auth get_mirrors_pending --query)
  printf '%s' "$PM" | grep -q 'vec {}' && break
  sleep 1
done
expect "  ...which the retry writes once the git canister answers" "$PM" '\(vec \{\}\)'

if [ -n "$BASE_AUTH_WASM" ]; then
  section "upgrade from $BASE_REF"
  # State written by the release mainnet starts from, through its own API
  # (its candid), on an authority and a governed git canister of that
  # release; then both upgraded to this build, the git canister by its
  # governor, and a check that the state carries over.
  (cd "$WORK" && dfx canister create base-auth --identity "$OP" --no-wallet --with-cycles 50000000000000 >/dev/null 2>&1)
  (cd "$WORK" && dfx canister install base-auth --identity "$OP" --wasm "$BASE_AUTH_WASM" >/dev/null 2>&1)
  BA=$(cd "$WORK" && dfx canister id base-auth)
  (cd "$WORK" && dfx canister create base-git --identity "$OP" --no-wallet --with-cycles 50000000000000 >/dev/null 2>&1)
  (cd "$WORK" && dfx canister install base-git --identity "$OP" --wasm "$BASE_GITC_WASM" --argument "(record { authority = principal \"$BA\" })" >/dev/null 2>&1)
  BID=$(cd "$WORK" && dfx canister id base-git)
  (cd "$WORK" && dfx canister create base-gov --identity "$OP" --no-wallet --with-cycles 20000000000000 >/dev/null 2>&1)
  (cd "$WORK" && dfx canister install base-gov --identity "$OP" --wasm "$GOV_WASM" \
    --argument "(record { target = principal \"$BID\"; approvers = vec { principal \"$OPP\" }; threshold = 1 : nat32; after_upgrade = opt \"registry_publish_canister\" })" >/dev/null 2>&1)
  BGOV=$(cd "$WORK" && dfx canister id base-gov)
  (cd "$WORK" && dfx canister update-settings base-gov --remove-controller "$OPP" --yes --identity "$OP" >/dev/null 2>&1)
  (cd "$WORK" && dfx canister update-settings base-git --set-controller "$BGOV" --yes --identity "$OP" >/dev/null 2>&1)
  BHOST="$BID.raw.localhost:$PORT"
  # Each call to whichever of the two has the method, by that release's
  # candid before the upgrade and this build's after.
  OLD_GIT_METHODS=" $(comm -23 <(did_methods "$BASE_GITC_DID") <(did_methods "$BASE_AUTH_DID") | tr '\n' ' ')"
  old() {
    local who=$1 m=$2; shift 2
    if [[ "$OLD_GIT_METHODS" == *" $m "* ]]; then call "$who" base-git "$m" "$@" --candid "$BASE_GITC_DID"; else call "$who" base-auth "$m" "$@" --candid "$BASE_AUTH_DID"; fi
  }
  new() {
    local who=$1 m=$2; shift 2
    if [[ "$GIT_METHODS" == *" $m "* ]]; then call "$who" base-git "$m" "$@" --candid "$GITC_DID"; else call "$who" base-auth "$m" "$@" --candid "$AUTH_DID"; fi
  }
  expect "$BASE_REF: its authority names its governed git canister" "$(old "$OP" set_git_canister "(principal \"$BID\")")" 'Ok'
  old "$OP" create_repo '("legacy-app")' >/dev/null
  old "$OP" create_repo '("legacy.name")' >/dev/null
  old "$OP" add_member "(\"legacy-app\", principal \"$T\", \"writer\")" >/dev/null
  LW=$WORK/legacy
  git init -q -b main "$LW"
  git -C "$LW" config user.name E2E
  git -C "$LW" config user.email e2e@local
  LSITE="http://$BHOST/site/legacy-app/"
  exp_of() { sed -n 's/.*expires_ns = \([0-9_]*\).*/\1/p' | tr -d _; }
  # The base wrote tokens with an expiry, a minter and optionally a key,
  # and sites already follow the newest approved commit. What must carry
  # over is that state, unchanged, and each rule still enforced.
  LT=$(old "$TEN" create_push_token "(\"legacy-app\", opt (7 : nat32), opt \"$(cat "$KEY.pub")\")" | ok_text)
  LURL="http://ic:$LT@$BHOST/legacy-app.git"
  lsigned() { git -C "$LW" -c gpg.format=ssh -c user.signingkey="$KEY.pub" push --signed "$LURL" main 2>&1 || true; }
  old "$OP" set_require_signed_push '("legacy-app", true)' >/dev/null
  echo '<!doctype html><title>l1</title>' >"$LW/index.html"; git -C "$LW" add -A; git -C "$LW" commit -qm l1
  expect "$BASE_REF: signed push with a key-bound token" "$(lsigned)" 'new branch'
  L1=$(git -C "$LW" rev-parse HEAD)
  old "$OP" set_site '("legacy-app", "")' >/dev/null
  old "$OP" set_required_votes '("legacy-app", 1 : nat32)' >/dev/null
  old "$OP" vote "(\"legacy-app\", \"$L1\", true)" >/dev/null
  echo '<!doctype html><title>l2</title>' >"$LW/index.html"; git -C "$LW" commit -qam l2
  expect "$BASE_REF: a second signed push" "$(lsigned)" 'main -> main'
  expect "$BASE_REF: serves the approved commit, not the tip" "$(served_at "$LSITE")" "^200 $L1"
  EXP_BEFORE=$(old "$TEN" list_push_tokens '("legacy-app")' | exp_of)

  expect "the authority of $BASE_REF upgrades to this build" "$( (cd "$WORK" && dfx canister install base-auth --mode upgrade --yes --identity "$OP" --wasm "$AUTH_WASM" 2>&1) && echo '<upgraded>' || true)" '<upgraded>$'
  GOVN=base-gov
  BUP=$(gov "$OP" propose "$(upgrade_to "$(sha "$GITC_WASM")")" | id_of)
  stage "$OP" "$BUP" "$GITC_WASM" >/dev/null
  expect "  ...and its git canister, by its governor" "$(flat "$(gov "$OP" vote "($BUP : nat64, variant { Approve }, null)")")" "upgraded $BID to $(sha "$GITC_WASM")"
  GOVN=governor
  expect "upgraded: still serves the approved commit" "$(served_at "$LSITE")" "^200 $L1"
  TOK=$(new "$TEN" list_push_tokens '("legacy-app")')
  expect "the token is listed with its key" "$TOK" 'key = opt "ssh-ed25519 '
  expect "  ...its minter" "$TOK" "minted_by = opt principal \"$T\""
  expect "  ...and its expiry unchanged" "$(echo "$TOK" | exp_of)" "^${EXP_BEFORE:-missing}\$"
  echo x >"$LW/x.txt"; git -C "$LW" add -A; git -C "$LW" commit -qm l3
  L3=$(git -C "$LW" rev-parse HEAD)
  # A bound token refuses unsigned pushes on its own; only an unbound one
  # shows the repo's require_signed_push survived.
  LPLAIN=$(new "$TEN" create_push_token '("legacy-app", null, null)' | ok_text)
  expect "signing still required: an unbound token's unsigned push is refused" "$(git -C "$LW" push "http://ic:$LPLAIN@$BHOST/legacy-app.git" main 2>&1 || true)" 'remote rejected.*requires signed pushes'
  expect "the key-bound token still pushes, signed" "$(lsigned)" 'main -> main'
  expect "the pushed commit is not served until approved" "$(served_at "$LSITE")" "^200 $L1"
  new "$OP" vote "(\"legacy-app\", \"$L3\", true)" >/dev/null
  expect "a vote after the upgrade moves the site" "$(served_at "$LSITE")" "^200 $L3"
  expect "push-cert still offered" "$(curl -s "$LURL/info/refs?service=git-receive-pack" | tr '\0' ' ')" 'push-cert='
  expect "the EVM nonce store starts empty (no pending tx carried over)" "$(new "$OP" evm_next_nonce)" '^\(null\)$'
  expect "a label taken by an old repo is refused" "$(new "$OP" create_repo '("legacy-name")')" "maps to the label .{0,2}legacy-name.{0,2}, which repo .{0,2}legacy[.]name"
  INFO=$(new "$OP" get_repo_info '("legacy-app")')
  expect "membership kept" "$INFO" "$T"
  expect "required votes kept" "$INFO" 'required_votes = 1'
fi

section "governor"
GZ=$WORK/authority.wasm.gz
gzip -9 -n -c "$AUTH_WASM" >"$GZ"
GZ_SHA=$(sha "$GZ")
RAW_SHA=$(sha "$AUTH_WASM")
# docs/GOVERNANCE.md, section 5, rehearsed on a second authority: the governor
# becomes its only controller and has none itself; an upgrade is a proposal
# whose module is staged in chunks and voted on by hash; the policy grows
# by vote; an objection holds an upgrade until outweighed or withdrawn; and
# a handover gives the target away, after which the governor is inert.
(cd "$WORK" && dfx canister create ruled --identity "$OP" --no-wallet --with-cycles 50000000000000 >/dev/null 2>&1)
(cd "$WORK" && dfx canister install ruled --identity "$OP" --wasm "$AUTH_WASM" >/dev/null 2>&1)
R=$(cd "$WORK" && dfx canister id ruled)
# State of its own, to find again after each upgrade: a price no default has.
call "$OP" ruled set_pricing "$(pricing 7777)" >/dev/null
(cd "$WORK" && dfx canister create governor --identity "$OP" --no-wallet --with-cycles 20000000000000 >/dev/null 2>&1)
(cd "$WORK" && dfx canister install governor --identity "$OP" --wasm "$GOV_WASM" \
  --argument "(record { target = principal \"$R\"; approvers = vec { principal \"$OPP\" }; threshold = 1 : nat32; after_upgrade = opt \"registry_publish_canister\" })" >/dev/null 2>&1)
GOV=$(cd "$WORK" && dfx canister id governor)
GOVN=governor
expect "governor installed, 1 of 1" "$(flat "$(gov "$OP" info --query)")" "threshold = 1 : nat32.*target = principal \"$R\""
# Immutable: the governor drops its last controller. Then the target goes to it alone.
(cd "$WORK" && dfx canister update-settings governor --remove-controller "$OPP" --yes --identity "$OP" >/dev/null 2>&1)
expect "the governor has no controllers" "$(flat "$(cd "$WORK" && dfx canister info "$GOV" --identity "$OP" 2>&1)")" "Controllers: *Module"
# A different module each time: dfx skips an install of the module already
# there without asking the IC, which would prove nothing.
expect "  ...so nobody can upgrade it" "$(cd "$WORK" && dfx canister install governor --mode upgrade --yes --identity "$OP" --wasm "$AUTH_WASM" 2>&1 || true)" 'controller'
(cd "$WORK" && dfx canister update-settings ruled --set-controller "$GOV" --yes --identity "$OP" >/dev/null 2>&1)
expect "the target is controlled by the governor alone" "$(flat "$(cd "$WORK" && dfx canister info "$R" --identity "$OP" 2>&1)")" "Controllers: $GOV *Module"
# The target mirrors the governor into its own feed (docs/GOVERNOR.md,
# "Following it"): only a controller qualifies.
expect "a non-controller is not the governor" "$(call "$OP" ruled feed_set_governor "(opt principal \"$T\")")" 'does not control'
expect "the governor is" "$(call "$OP" ruled feed_set_governor "(opt principal \"$GOV\")")" 'Ok'
expect "  ...and a tenant cannot set it" "$(call "$TEN" ruled feed_set_governor "(opt principal \"$GOV\")")" 'is not an operator'
expect "  ...so its old controller cannot upgrade it" "$(cd "$WORK" && dfx canister install ruled --mode upgrade --yes --identity "$OP" --wasm "$GOV_WASM" 2>&1 || true)" 'controller'
expect "only a controller may publish the target's record" "$(call "$OP" ruled registry_publish_canister "(\"$(printf 'a%.0s' $(seq 40))\", \"$(printf 'b%.0s' $(seq 64))\")")" 'only a controller'

expect "a non-approver cannot propose" "$(gov "$TEN" propose "$(upgrade_to "$GZ_SHA")")" 'only an approver'
# What the governor refuses before it pays for the message (its ingress
# filter, ic-governor's Ingress): nobody tends its cycles. A read is a
# query and no one's as an update, a change's argument is one its method
# can read, of the size the method needs.
expect "a read sent as an update is refused, from anyone" "$(gov anonymous info --update)" 'is not an operator'
expect "  ...an approver too" "$(gov "$OP" cycle_balance --update)" 'is not an operator'
expect "a withdrawal weighs a withdrawal's argument" "$(gov "$OP" withdraw --type raw "$(printf '00%.0s' $(seq 100))")" 'withdraw: the argument is 100 bytes, and a call of it carries at most 64'
expect "bytes a method cannot read are not taken, from an approver either" "$(gov "$OP" stage --type raw "$(printf '00%.0s' $(seq 40))")" "stage: the argument is not this call's"
expect "a chunk over the chunk size is not taken" "$(head -c 1200000 /dev/zero | od -An -v -tx1 | tr -d ' \n' >"$WORK/big.hex"; gov "$OP" stage --type raw --argument-file "$WORK/big.hex")" 'stage: the argument is 1200000 bytes, and a call of it carries at most'
expect "a method the governor has not is refused" "$(cd "$WORK" && dfx canister call governor no_such_call --identity "$OP" 2>&1)" 'no such call|has no .*method'
expect "it says what it holds, to anyone" "$(gov anonymous cycle_balance --query)" '^\([0-9_]+ : nat64\)'
U1=$(gov "$OP" propose "$(upgrade_to "$GZ_SHA")" | id_of)
expect "an upgrade is proposed" "$U1" '^[0-9]+$'
expect "an approver reviews it by an update, for a certified answer" "$(flat "$(gov "$OP" review "($U1 : nat64)")")" "Ok = record.*id = $U1 : nat64"
expect "  ...and no one else does" "$(gov "$TEN" review "($U1 : nat64)")" 'only an approver'
expect "the governor says what it calls after an upgrade" "$(flat "$(gov "$OP" info --query)")" 'after_upgrade = opt "registry_publish_canister"'
expect "no approval before the module is staged" "$(gov "$OP" vote "($U1 : nat64, variant { Approve }, null)")" 'stage the whole module'
expect "a non-approver cannot stage" "$(gov "$TEN" stage "($U1 : nat64, 0 : nat64, blob \"\\00\")")" 'only an approver'
expect "a chunk at the wrong offset is refused" "$(gov "$OP" stage "($U1 : nat64, 7 : nat64, blob \"\\00\")")" 'expected offset 0'
expect "the module is staged in chunks, hash matching" "$(flat "$(stage "$OP" "$U1" "$GZ")")" "ready = true.*staged_sha256 = \"$GZ_SHA\"|staged_sha256 = \"$GZ_SHA\".*ready = true"
# A chain config whose RPC canister, the governor, answers none of the
# chain's calls: every publish fails before anything is sent, so the
# target keeps its record and tries it again (own_records).
expect "the target is given a chain whose RPC canister answers nothing" "$(call "$OP" ruled evm_set_config "(\"$GOV\", \"dfx_test_key\", 11155111 : nat64, vec {})")" 'Ok'
expect "  ...and a registry" "$(call "$OP" ruled evm_set_registry '("0x00000000000000000000000000000000000000aa")')" 'Ok'
# A CREATE whose gas limit is under what its init code uses before it runs
# is invalid on the chain: it is refused before any outcall, so no nonce is
# reserved and nothing is logged as possibly live. 1,000 bytes of PUSH1
# need 69,064.
INIT=$(printf '60%.0s' $(seq 1000))
expect "a deploy under the gas its init code needs is refused before it is signed" "$(call "$OP" ruled evm_deploy "(\"$INIT\", 69063 : nat64)")" 'under the 69064 a CREATE'
expect "  ...with no nonce reserved" "$(call "$OP" ruled evm_next_nonce --query)" '^\(null\)$'
expect "  ...and nothing logged" "$(call "$OP" ruled evm_deploy_history '(null)' --query)" 'vec \{\}'
OUT=$(flat "$(gov "$OP" vote "($U1 : nat64, variant { Approve }, null)")")
expect "1 of 1 approves: executed in the same call" "$OUT" "reached = true.*Ok = \"upgraded $R to $GZ_SHA \\(commit $COMMIT\\), stopped for the install"
# A target an execution left stopped is started by an approver; one
# that runs is left as it is.
expect "  ...an approver may start the target, which runs already" "$(flat "$(gov "$OP" start '()')")" '^\(variant \{ Ok \}\)$'
expect "  ...and nobody else" "$(gov "$TEN" start '()')" 'only an approver'
expect "  ...the target asked the new code to publish its record, which failed and is kept" "$OUT" 'record not published: .*tried again in 60 s until it lands'
PEND=$(flat "$(call "$OP" ruled registry_pending_records --query)")
expect "  ...the record kept names the voted module" "$PEND" "module_sha256 = \"$GZ_SHA\""
expect "  ...after one failed try" "$PEND" 'failed_tries = 1 : nat32'
expect "  ...the IC reports the voted module" "$(cd "$WORK" && dfx canister info "$R" --identity "$OP" 2>&1)" "Module hash: 0x$GZ_SHA"
expect "  ...and the target's state survived" "$(call "$OP" ruled get_pricing --query)" 'git_canister_floor = opt \(7_777 : nat64\)'
expect "  ...and it is logged with its ballot" "$(flat "$(gov "$OP" log '(0 : nat64, 100 : nat32)' --query)")" "id = $U1 : nat64.*outcome = \"executed: upgraded"

# The policy grows by vote: 1 of 1 adds two approvers and raises K to 2.
P1=$(dfx identity get-principal --identity "$V1")
P2=$(dfx identity get-principal --identity "$V2")
PO=$(gov "$OP" propose "(variant { Policy = record { approvers = vec { principal \"$OPP\"; principal \"$P1\"; principal \"$P2\" }; threshold = 2 : nat32 } })" | id_of)
expect "K = 0 is refused when proposed" "$(gov "$OP" propose "(variant { Policy = record { approvers = vec { principal \"$OPP\" }; threshold = 0 : nat32 } })")" 'at least 1'
expect "policy change executed by the one approver" "$(flat "$(gov "$OP" vote "($PO : nat64, variant { Approve }, null)")")" 'policy is now 2 of 3'
expect "  ...in effect" "$(flat "$(gov "$OP" info --query)")" 'threshold = 2 : nat32'

# Under 2 of 3 an upgrade (back to the raw module) waits, and an objection
# holds it. This one is installed into the target as it runs, and says so.
U2=$(gov "$V1" propose "$(upgrade_running_to "$RAW_SHA")" | id_of)
expect "an upgrade into a running target says so to whoever reviews it" "$(flat "$(gov "$V1" review "($U2 : nat64)")")" 'running = opt true'
stage "$V1" "$U2" "$AUTH_WASM" >/dev/null
expect "one approval of two: held" "$(flat "$(gov "$OP" vote "($U2 : nat64, variant { Approve }, null)")")" 'reached = false'
expect "an objection needs a reason" "$(gov "$V2" vote "($U2 : nat64, variant { Object }, null)")" 'reason'
expect "an objection with a reason is counted" "$(flat "$(gov "$V2" vote "($U2 : nat64, variant { Object }, opt \"rebuild did not match yet\")")")" 'objections = 1'
expect "  ...and a second approval does not outweigh it (2 - 1 < 2)" "$(flat "$(gov "$V1" vote "($U2 : nat64, variant { Approve }, null)")")" 'reached = false'
expect "  ...the proposal lists the objection's reason" "$(gov "$OP" proposals --query)" 'rebuild did not match yet'
expect "  ...and so does a page of the open proposals" "$(flat "$(gov "$OP" proposals_page '(0 : nat64, 10 : nat32)' --query)")" 'next = null;.*rebuild did not match yet'
# A poll now, while the objection stands: a ballot replaced before the
# next poll is never seen, since the governor keeps only the latest.
expect "a poll reports the governor's history so far" "$(call "$OP" ruled feed_poll_governor)" 'Ok = [0-9_]+ : nat64'
GFEED=$(curl -s "http://$R.raw.localhost:$PORT/feed")
expect "  ...as ic-git's own feed" "$(flat "$GFEED")" '<title>ic-git</title>'
expect "  ...with the first upgrade executed" "$(flat "$GFEED")" "proposal $U1 executed"
expect "  ...the policy change" "$(flat "$GFEED")" 'policy 2 of 3'
expect "  ...the objection with its reason" "$(flat "$GFEED")" 'object proposal.*Reason: rebuild did not match yet'
expect "  ...and the module is unchanged" "$(cd "$WORK" && dfx canister info "$R" --identity "$OP" 2>&1)" "Module hash: 0x$GZ_SHA"
expect "the objector approves instead: 3 approvals, executed" "$(flat "$(gov "$V2" vote "($U2 : nat64, variant { Approve }, null)")")" "Ok = \"upgraded $R to $RAW_SHA \\(commit $COMMIT\\), it ran throughout"
PEND=$(flat "$(call "$OP" ruled registry_pending_records --query)")
expect "  ...and the record kept is the new module's" "$PEND" "module_sha256 = \"$RAW_SHA\""
refuse "  ...as the upgrade dropped the old one's" "$PEND" "$GZ_SHA"

# The next poll adds only what changed since: the approval that replaced
# the objection, and the execution.
expect "the next poll adds the approval and the execution" "$(call "$OP" ruled feed_poll_governor)" 'Ok = 2 : nat64'
GFEED=$(curl -s "http://$R.raw.localhost:$PORT/feed")
expect "  ...so the feed has the second upgrade executed" "$(flat "$GFEED")" "proposal $U2 executed"
expect "  ...and nothing twice" "$(call "$OP" ruled feed_poll_governor)" 'Ok = 0 : nat64'
expect "  ...the IC reports it" "$(cd "$WORK" && dfx canister info "$R" --identity "$OP" 2>&1)" "Module hash: 0x$RAW_SHA"

# A withdrawn proposal is logged and gone.
W=$(gov "$V1" propose "(variant { Handover = record { successor = principal \"$P1\" } })" | id_of)
expect "only the proposer withdraws" "$(gov "$OP" withdraw "($W : nat64)")" 'only the proposer'
gov "$V1" withdraw "($W : nat64)" >/dev/null
expect "  ...withdrawn and logged" "$(flat "$(gov "$OP" log '(0 : nat64, 100 : nat32)' --query)")" "id = $W : nat64.*outcome = \"withdrawn\""
# One the approvers turn down (2 of 3: two against) any approver can withdraw.
D=$(gov "$V1" propose "$(upgrade_to "$(printf '0%.0s' $(seq 64))")" | id_of)
gov "$OP" vote "($D : nat64, variant { Reject }, null)" >/dev/null
expect "one rejection of three: only the proposer can still withdraw" "$(gov "$OP" withdraw "($D : nat64)")" 'not turned down'
gov "$V2" vote "($D : nat64, variant { Object }, opt \"no such build\")" >/dev/null
gov "$OP" withdraw "($D : nat64)" >/dev/null
expect "  ...two against: another approver withdraws it" "$(flat "$(gov "$OP" log '(0 : nat64, 100 : nat32)' --query)")" "id = $D : nat64.*outcome = \"withdrawn\""
expect "a handover to the governor itself is refused" "$(gov "$OP" propose "(variant { Handover = record { successor = principal \"$GOV\" } })")" 'this governor'

# The handover: the target to a successor (here the operator), 2 of 3.
H=$(gov "$OP" propose "(variant { Handover = record { successor = principal \"$OPP\" } })" | id_of)
gov "$OP" vote "($H : nat64, variant { Approve }, null)" >/dev/null
expect "handover executed at the second approval" "$(flat "$(gov "$V2" vote "($H : nat64, variant { Approve }, null)")")" "is now controlled by $OPP alone"
expect "  ...the target's only controller is the successor" "$(flat "$(cd "$WORK" && dfx canister info "$R" --identity "$OP" 2>&1)")" "Controllers: $OPP *Module"
expect "  ...the governor says so" "$(flat "$(gov "$OP" info --query)")" "handed_over_to = opt principal \"$OPP\""
expect "  ...and refuses anything further" "$(gov "$OP" propose "$(upgrade_to "$GZ_SHA")")" 'inert'
expect "the successor can upgrade the target again" "$( (cd "$WORK" && dfx canister install ruled --mode upgrade --upgrade-unchanged --yes --identity "$OP" --wasm "$GZ" 2>&1) || true)" 'Upgraded|Installed|Module hash'

section "console reads"
expect "the EVM deploy log is read by repo" "$(ic anonymous evm_deploy_history '(opt "e2e-app")' --query)" 'vec \{\}'
expect "  ...or across every repo" "$(ic anonymous evm_deploy_history '(null)' --query)" 'vec \{\}'
# A caller from before the argument sends none (the bytes of an empty
# argument list), and is answered: the reply decodes, it is not a trap.
expect "  ...and a caller from before it, who sends no argument" "$(ic anonymous evm_deploy_history --type raw 4449444c0000 --query)" '\(vec \{\}\)'
for p in pricing e2e-app/info "account/$T" e2e-app/deploys; do
  expect "/api/$p" "$(curl -s "http://$AHOST/api/$p")" '^\{'
done
# After the cut the console reads these from the git canister's origin, so
# the gateway must let a page on another canister's host read them.
expect "the gateway serves the authority's /api with CORS for a page on another host" "$(curl -sI -H "Origin: http://$HOST" "http://$AHOST/api/pricing" | tr -d '\r' | tr 'A-Z' 'a-z')" '^access-control-allow-origin: \*$'
if command -v node >/dev/null; then
  expect "console routes (tools/console-routes-test.mjs)" "$(node "$ROOT/tools/console-routes-test.mjs" 2>&1)" 'all passed'
  expect "the browser's line diff (tools/browser-diff-test.mjs)" "$(node "$ROOT/tools/browser-diff-test.mjs" 2>&1)" 'checks passed'
  expect "the console against hostile answers (tools/console-escape-test.mjs)" "$(node "$ROOT/tools/console-escape-test.mjs" 2>&1)" 'checks passed'
  expect "what a voter is shown, checked against the commit's id (tools/console-objects-test.mjs)" "$(node "$ROOT/tools/console-objects-test.mjs" 2>&1)" '[0-9]+ checks passed'
fi
if command -v node >/dev/null; then
  cat >"$WORK/reads.mjs" <<'EOF'
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
globalThis.crypto ??= webcrypto;
const [page, port, G, A, T] = process.argv.slice(2);
// As if the page were served by the local gateway.
globalThis.location = { hostname: 'localhost', origin: 'http://localhost:' + port };
const html = readFileSync(page, 'utf8');
const IC = new Function(html.slice(html.indexOf('// === candid ==='), html.indexOf('// === end candid ===')) + '\nreturn IC;')();
const ACCOUNT = { record: { owner: 'principal', subaccount: { opt: 'blob' } } };
const ICP = 'ryjl3-tyaaa-aaaaa-aaaba-cai';
// The console's routes block: on a replica it learns the authority from
// the serving canister (get_authority on the git canister; a
// canister with no such method is the authority itself).
const Routes = new Function(html.slice(html.indexOf('// === routes ==='), html.indexOf('// === end routes ===')) + '\nreturn Routes;')();
const loc = { hostname: G + '.raw.localhost', host: G + '.raw.localhost:' + port, protocol: 'http:' };
const reads = {
  authority: async () => { const a = await Routes.authorityOf(loc, IC.query); if (a !== A) throw new Error('names ' + a + ', not ' + A); },
  ledger: () => IC.query('ryjl3-tyaaa-aaaaa-aaaba-cai', 'icrc1_balance_of', [ACCOUNT], [{ owner: T, subaccount: null }]),
  cmc_rate: () => IC.query('rkp4c-7iaaa-aaaaa-aaaca-cai', 'get_icp_xdr_conversion_rate', [], []),
  get_site: () => IC.query(G, 'get_site', ['text'], ['e2e-app']),
  get_deploy_config: () => IC.query(A, 'get_deploy_config', ['text'], ['e2e-app']),
  list_push_tokens: () => IC.query(G, 'list_push_tokens', ['text'], ['e2e-app']),
  pending_icp_deposits: () => IC.query(A, 'pending_icp_deposits', [], []),
  // The gas section's reads, with the local ICP ledger as the gas ledger
  // again, as in section "gas balance", which left the tenant 30000000.
  get_gas_ledger: async () => { const r = (await IC.query(A, 'get_gas_ledger', [], []))[0]; if (r.Ok !== ICP) throw new Error('names ' + JSON.stringify(r)); },
  get_gas_account: async () => { const a = (await IC.query(A, 'get_gas_account', ['principal'], [T]))[0].Ok; if (a.available !== 30000000n || a.withdrawn !== 20000000n || a.reserved !== 0n) throw new Error('read ' + a.available + ' available, ' + a.withdrawn + ' withdrawn, ' + a.reserved + ' reserved'); },
  get_gas_charges: async () => { const c = (await IC.query(A, 'get_gas_charges', ['principal'], [T]))[0].Ok; if (!Array.isArray(c)) throw new Error('no list of charges'); },
  pending_gas_transfers: () => IC.query(A, 'pending_gas_transfers', [], []),
  gas_token: async () => { const [[fee], [d], [sym]] = await Promise.all(['icrc1_fee', 'icrc1_decimals', 'icrc1_symbol'].map(m => IC.query(ICP, m, [], []))); if (fee !== 10000n || d !== 8 || typeof sym !== 'string') throw new Error(fee + ' ' + d + ' ' + sym); },
};
for (const [name, f] of Object.entries(reads)) {
  try { await f(); console.log('ok ' + name); } catch (e) { console.log('err ' + name + ': ' + e.message); }
}
EOF
  ic "$OP" set_gas_ledger "(opt principal \"$ICP_LEDGER\")" >/dev/null
  OUT=$(node "$WORK/reads.mjs" "$ROOT/browser/index.html" "$PORT" "$G" "$A" "$T" 2>&1 || true)
  ic "$OP" set_gas_ledger '(null)' >/dev/null
  for r in authority ledger cmc_rate get_site get_deploy_config list_push_tokens pending_icp_deposits get_gas_ledger get_gas_account get_gas_charges pending_gas_transfers gas_token; do
    expect "console query $r (page code, local origin)" "$OUT" "ok $r"
  done
fi

section "the old host's URLs"
# docs/CANISTER_SPLIT.md, step 16.6: until the cut of 2026-11 the remotes and
# the sites were at the authority's host, and it answers those URLs with a
# permanent redirect to the same path on the git canister: a site's, and a
# remote's, which git follows on its first request
# (http.followRedirects=initial).
W=$WORK/work
OLD="http://$A.raw.localhost:$PORT"
NEW="http://$G.raw.localhost:$PORT"
OLD_SITE=$(served)
expect "an old site URL is a permanent redirect to the git canister" "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "$OLD/site/e2e-app/")" "^308 $NEW/site/e2e-app/\$"
expect "  ...which a browser follows to the commit served there" "$(curl -sL -D "$WORK/h" -o /dev/null "$OLD/site/e2e-app/" -w '%{http_code} '; tr -d '\r' <"$WORK/h" | grep -i '^x-ic-git-commit:' | cut -d' ' -f2)" "^${OLD_SITE%% *} ${OLD_SITE#* }"
expect "  ...an old remote's advertisement likewise, query kept" "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "$OLD/e2e-app.git/info/refs?service=git-upload-pack")" "^308 $NEW/e2e-app.git/info/refs[?]service=git-upload-pack\$"
expect "  ...a write is not redirected" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$OLD/e2e-app.git/git-upload-pack")" '^404$'
expect "  ...nor the authority's own paths" "$(curl -s -o /dev/null -w '%{http_code}' "$OLD/feed/e2e-app")" '^200$'
OLD_HEAD=$(git -C "$W" rev-parse HEAD)
expect "git ls-remote at the old URL follows to the git canister" "$(git ls-remote "$OLD/e2e-app.git" 2>&1)" "^$OLD_HEAD[[:space:]]+refs/heads/main|$OLD_HEAD	refs/heads/main"
rm -rf "$WORK/old-clone"
git clone -q "$OLD/e2e-app.git" "$WORK/old-clone" 2>/dev/null || true
expect "  ...a clone from it has the remote's tip" "$(git -C "$WORK/old-clone" rev-parse HEAD 2>&1)" "^$OLD_HEAD\$"
commit site/h.txt h after-redirect
signed "$URL" >/dev/null || true
expect "  ...and a fetch from it brings what was pushed since" "$(git -C "$WORK/old-clone" fetch -q origin 2>&1; git -C "$WORK/old-clone" rev-parse origin/main 2>&1)" "$(git -C "$W" rev-parse HEAD)"
commit site/i.txt i at-the-old-url
# Git follows the redirect, but the token stays with the old host: the
# git canister asks for one, and a push needs its own URL.
expect "  ...but a push at the old URL arrives without its token" "$(signed "http://ic:$BOUND@$A.raw.localhost:$PORT/e2e-app.git" || true)" 'push token required|Authentication failed|could not read|[Uu]nauthorized'
refuse "  ...and does not land" "$(ic "$OP" list_refs '("e2e-app")' --query)" "$(git -C "$W" rev-parse HEAD)"
git -C "$W" reset -q --hard HEAD~1

# A run with no release to upgrade from says so where its count is read:
# with no tag to find and no BASE_MODULES the section is left out, and a
# count alone does not show it.
if [ -z "$BASE_AUTH_WASM" ]; then
  printf '\nNOT RUN: the upgrade from a release (no tag found, and no BASE_MODULES; BASE_REF=%s)\n' "${BASE_REF:-unset}"
fi
printf '\n%d passed, %d failed\n' "$PASSED" "$FAILED"
[ "$FAILED" -eq 0 ]
