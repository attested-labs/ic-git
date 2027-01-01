#!/usr/bin/env bash
# Bring ic-git up on the local replica `dfx start` runs.
#
#   dfx start --clean --background
#   tools/local-up.sh
#
# ic-git is two canisters and the governor of one (docs/CANISTER_SPLIT.md):
# the authority (accounts, ballots, deploys), the git canister (the remote,
# the objects, the sites) and the git canister's governor. The authority
# takes messages only from a git canister it has been told of, and is told
# only of one that a governor with no controllers alone controls. So this
# installs all three as the current dfx identity, makes that identity the
# governor's one approver, gives the governor up, hands the git canister to
# it, and names the git canister to the authority. The identity stays the
# authority's controller, and so its operator.
#
# Local only: it installs whatever this tree builds, to the local network.
# A mainnet install is a reproducible build and a proposal
# (REPRODUCIBLE_BUILD.md, docs/GOVERNOR.md).
set -euo pipefail
cd "$(dirname "$0")/.."

# Quiet unless it fails: dfx narrates every step on stderr.
run() {
  local out
  out=$("$@" 2>&1) || { printf '%s\n' "$out" >&2; exit 1; }
}

me=$(dfx identity get-principal)
echo "building the site host, the authority, the git canister and the governor (minutes, the first time)"
run tools/build-site-host.sh
for c in authority git_canister git_governor; do
  run dfx canister create "$c" --no-wallet
done
run dfx build authority
run dfx build git_canister
run cargo build --target wasm32-unknown-unknown --release -p governor_canister
authority=$(dfx canister id authority)
git=$(dfx canister id git_canister)
governor=$(dfx canister id git_governor)
echo "installing"
run dfx canister install authority
run dfx canister install git_canister --argument "(record { authority = principal \"$authority\" })"
run dfx canister install git_governor --wasm target/wasm32-unknown-unknown/release/governor_canister.wasm \
  --argument "(record { target = principal \"$git\"; approvers = vec { principal \"$me\" }; threshold = 1 : nat32; after_upgrade = opt \"registry_publish_canister\" })"
run dfx canister update-settings git_governor --remove-controller "$me" --yes
run dfx canister update-settings git_canister --set-controller "$governor" --yes
named=$(dfx canister call authority set_git_canister "(principal \"$git\")" 2>&1)
case "$named" in
  *Ok*) ;;
  *) echo "the authority did not take the git canister: $named" >&2; exit 1 ;;
esac

port=$(dfx info webserver-port)
echo "authority     : $authority"
echo "git canister  : $git  (remotes at http://$git.raw.localhost:$port/<repo>.git)"
echo "its governor  : $governor  (approver: $me)"
