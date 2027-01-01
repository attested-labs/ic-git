#!/usr/bin/env bash
# Drive the governor (docs/GOVERNOR.md) from an approver's terminal.
#
#   tools/governor.sh status                       policy, open proposals, log
#   tools/governor.sh propose-upgrade <module.gz> <commit>
#                                                  propose installing the module,
#                                                  built from <commit> (40 hex),
#                                                  into the governor's target and
#                                                  stage it; prints the proposal id
#                                                  (RUNNING=1: installed into
#                                                  the target as it runs, not
#                                                  stopped first; for a target
#                                                  that will not stop)
#   tools/governor.sh stage <id> <module.gz>       (re)stage an upgrade's module,
#                                                  e.g. after an interrupted run
#   tools/governor.sh review <id>                  the proposal as the governor
#                                                  holds it, by an update: a
#                                                  certified answer, where
#                                                  status is one replica's word
#   tools/governor.sh vote <id> approve|reject     show the proposal as review
#   tools/governor.sh vote <id> object "<reason>"   does, then, once you say
#                                                  yes, cast or replace your
#                                                  ballot (YES=1: no question)
#   tools/governor.sh execute <id>                 retry a reached proposal
#   tools/governor.sh start                        start the target, for one an
#                                                  execution left stopped
#   tools/governor.sh withdraw <id>                drop your own proposal, or
#                                                  one the approvers turned down
#
# Policy and handover proposals are rarer and are made with dfx directly
# (docs/GOVERNOR.md has the commands).
#
# Environment: GOVERNOR (the governor's canister id, or its name in
# canister_ids.json: "governor" (default), ic-git's, or "git_governor", the
# git canister's, docs/CANISTER_SPLIT.md step 15), APPROVER (dfx identity;
# default icgit-admin-encrypt), NETWORK (default https://icp-api.io). Each
# update call is signed by the approver's identity, so an encrypted identity
# asks for its passphrase per call: one to propose, one per 1 MiB of module,
# two per ballot (the review, then the vote).
set -euo pipefail
cd "$(dirname "$0")/.."

NETWORK=${NETWORK:-https://icp-api.io}
APPROVER=${APPROVER:-icgit-admin-encrypt}
DID=canisters/governor/governor.did
# The hints below repeat the governor this run was given, so the next
# command goes to the same one (a vote cast without it goes to ic-git's).
HINT=${GOVERNOR:+GOVERNOR=$GOVERNOR }
GOVERNOR=${GOVERNOR:-governor}
# One of the two names rather than an id: look it up on ic. Only those two,
# so a slip ("git") cannot resolve to a canister that is no governor.
case "$GOVERNOR" in
  governor|git_governor) GOVERNOR=$(sed -n "/\"$GOVERNOR\"/,/}/s/.*\"ic\": *\"\([^\"]*\)\".*/\1/p" canister_ids.json 2>/dev/null | head -1) ;;
  *-*) ;;
  *) echo "GOVERNOR must be a canister id, governor or git_governor; not $GOVERNOR" >&2; exit 2 ;;
esac
[ -n "$GOVERNOR" ] || { echo "set GOVERNOR to the governor's canister id, or its name in canister_ids.json" >&2; exit 2; }

gov() { dfx canister --network "$NETWORK" --identity "$APPROVER" call "$GOVERNOR" --candid "$DID" "$@"; }
query() { dfx canister --network "$NETWORK" --identity anonymous call "$GOVERNOR" --candid "$DID" --query "$@"; }

# Stage MODULE for proposal ID in 1 MiB chunks, each at its offset. The
# governor appends what it is sent and cannot take it back, so the file is
# checked against the proposal's module_sha256 before any byte goes out: the
# wrong file would leave the proposal unusable until withdrawn. A chunk the
# governor already holds is accepted and changes nothing, so a call whose
# outcome is unknown (dfx failed) is simply retried, and a whole run can be
# repeated to finish one that was interrupted. A refusal the governor
# answered with is final, so it is reported once and not retried. Only
# stdout is captured: dfx asks for an encrypted identity's passphrase on the
# terminal, and refuses when stderr is not one.
stage_module() {
  local id=$1 module=$2 expected sha work part off=0 try out
  expected=$(query proposals --output json | jq -r --arg id "$id" '.[] | select(.id == $id) | .change.Upgrade.module_sha256 // empty')
  [ -n "$expected" ] || { echo "no open upgrade proposal $id" >&2; exit 1; }
  sha=$(shasum -a 256 "$module" | cut -d' ' -f1)
  [ "$sha" = "$expected" ] || { echo "$module hashes to $sha; proposal $id expects $expected" >&2; exit 1; }
  work=$(mktemp -d)
  trap "rm -rf '$work'" EXIT
  split -b 1048576 "$module" "$work/c."
  for part in "$work"/c.*; do
    printf '(%s : nat64, %s : nat64, blob "%s")' "$id" "$off" "$(od -An -v -tx1 "$part" | tr -d ' \n' | sed 's/../\\&/g')" >"$part.arg"
    for try in 1 2 3; do
      if out=$(gov stage --argument-file "$part.arg"); then
        printf '%s' "$out" | grep -q 'Ok = record' && break
        echo "stage at offset $off refused: $out" >&2; exit 1
      fi
      echo "stage at offset $off failed (try $try)" >&2
      [ "$try" -lt 3 ] || exit 1
    done
    printf '%s\n' "$out"
    off=$((off + $(wc -c <"$part")))
  done
  printf '%s' "$out" | grep -q 'ready = true' || { echo "proposal $id is not ready after staging: $out" >&2; exit 1; }
  echo "proposal $id is staged; vote with: ${HINT}tools/governor.sh vote $id approve"
}

cmd=${1:-}
[ -n "$cmd" ] || { sed -n '2,/^set -/{/^#/p;}' "$0"; exit 2; }
shift
case "$cmd" in
  status)
    query info
    query proposals
    # The log is paged; walk it from the start.
    from=0
    while [ -n "$from" ]; do
      out=$(query log "($from : nat64, 100 : nat32)")
      printf '%s\n' "$out"
      from=$(printf '%s' "$out" | tr '\n' ' ' | sed -n 's/.*next = opt (\{0,1\}\([0-9_]*\) : nat64.*/\1/p' | tr -d _)
    done
    ;;
  propose-upgrade)
    module=${1:?module file (.wasm.gz from tools/reproducible-build.sh --docker)}
    # The commit the module was built from, never the checkout's HEAD: the
    # proposal, and after it the record (ic-git#canister, or ic-git#git for
    # the git canister), binds the two together.
    commit=${2:?the commit the module was built from (40 hex digits)}
    [ ${#commit} -eq 40 ] || { echo "commit must be the full 40-digit hash" >&2; exit 2; }
    # tools/reproducible-build.sh names its artifacts after the commit's first 7 digits.
    built=$(basename "$module" | sed -n 's/.*-\([0-9a-f]\{7\}\)\.wasm\(\.gz\)\{0,1\}$/\1/p')
    if [ -n "$built" ] && [ "${commit:0:7}" != "$built" ]; then
      echo "$module was built from $built..., not $commit" >&2; exit 2
    fi
    # The install is paid by the target, whose only controller is the
    # governor, so nothing but its own cycle_balance says whether it can:
    # umobs could not at the cut (docs/CANISTER_SPLIT.md, step 16.0) and the
    # proposal executed into an error. Refuse under MIN_TARGET_CYCLES
    # (200 G by default); a target without the query is proposed to anyway.
    target=$(query info | tr '\n' ' ' | sed -n 's/.*target = principal "\([a-z0-9-]*\)".*/\1/p')
    min=${MIN_TARGET_CYCLES:-200000000000}
    bal_did=$(mktemp); echo 'service : { cycle_balance : () -> (nat64) query }' >"$bal_did"
    bal=$(dfx canister --network "$NETWORK" --identity anonymous call "$target" cycle_balance '()' --candid "$bal_did" --query 2>/dev/null | tr -d '_ ' | sed -n 's/^(\([0-9]*\):nat64)$/\1/p' || true)
    rm -f "$bal_did"
    if [ -z "$bal" ]; then
      echo "the target $target does not report its cycles (no cycle_balance query); proposing anyway" >&2
    elif [ "$bal" -lt "$min" ]; then
      echo "the target $target holds $bal cycles, under the $min an install needs with room to spare; deposit first:" >&2
      echo "  dfx canister --network $NETWORK --identity $APPROVER deposit-cycles <amount> $target" >&2
      exit 1
    else
      echo "the target $target holds $bal cycles"
    fi
    sha=$(shasum -a 256 "$module" | cut -d' ' -f1)
    echo "proposing: commit $commit, module $sha ($(wc -c <"$module" | tr -d ' ') bytes)"
    # A governor from 0.3.0 stops its target for the install and starts
    # it after. RUNNING=1 proposes an install into the target as it
    # runs, for a target that will not stop (docs/GOVERNOR.md, "Stopped
    # for the install"); the proposal says so, and the ballots are on it.
    running=
    if [ "${RUNNING:-0}" = 1 ]; then
      running='; running = opt true'
      echo "proposing an install into the target AS IT RUNS (RUNNING=1)"
    fi
    out=$(gov propose "(variant { Upgrade = record { commit = \"$commit\"; module_sha256 = \"$sha\"; arg = blob \"\"$running } })")
    id=$(printf '%s' "$out" | sed -n 's/.*Ok = \([0-9_]*\) : nat64.*/\1/p' | tr -d _)
    [ -n "$id" ] || { echo "$out" >&2; exit 1; }
    echo "proposal $id; staging (if this stops, finish with: ${HINT}tools/governor.sh stage $id $module)"
    stage_module "$id" "$module"
    ;;
  stage) stage_module "${1:?proposal id}" "${2:?module file}" ;;
  start) gov start '()' ;;
  review) gov review "(${1:?proposal id} : nat64)" ;;
  vote)
    id=${1:?proposal id}
    case "${2:-}" in approve|reject|object) ;; *) echo "approve, reject or object" >&2; exit 2 ;; esac
    # What the ballot is on, as the governor holds it, certified: status
    # and the log are one replica's word, and a ballot cast on what one
    # replica showed is cast blind. Compare its commit and module_sha256
    # with your own build before saying yes.
    echo "proposal $id, as the governor holds it (certified):"
    gov review "($id : nat64)"
    if [ "${YES:-0}" != 1 ]; then
      read -r -p "cast $2 on proposal $id? [y/N] " answer
      case "$answer" in y|Y|yes) ;; *) echo "no ballot cast" >&2; exit 1 ;; esac
    fi
    case "$2" in
      approve) gov vote "($id : nat64, variant { Approve }, null)" ;;
      reject) gov vote "($id : nat64, variant { Reject }, null)" ;;
      object)
        reason=${3:?an objection needs a reason}
        reason=${reason//\\/\\\\}
        gov vote "($id : nat64, variant { Object }, opt \"${reason//\"/\\\"}\")"
        ;;
      *) echo "approve, reject or object" >&2; exit 2 ;;
    esac
    ;;
  execute) gov execute "(${1:?proposal id} : nat64)" ;;
  withdraw) gov withdraw "(${1:?proposal id} : nat64)" ;;
  *) echo "unknown command: $cmd" >&2; exit 2 ;;
esac
