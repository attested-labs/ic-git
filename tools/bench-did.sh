#!/usr/bin/env bash
# The candid of an authority built with the `bench` feature, on stdout:
# canisters/authority/authority.did with the build spike's bench
# (canisters/authority/bench.did) added, its types ahead of the file and
# its methods at the end of the service. A release is built without the
# feature and its candid is authority.did alone. The canister's tests, run with
# `--features bench`, hold what this prints to what that build exports.
#
#   tools/bench-did.sh >authority-bench.did
set -euo pipefail
DIR=$(cd "$(dirname "$0")/../canisters/authority" && pwd)
RELEASE=$DIR/authority.did
BENCH=$DIR/bench.did
# The service is the end of each file, closed by a brace on a line of its own.
for f in "$RELEASE" "$BENCH"; do
  if [ "$(tail -n 1 "$f")" != "}" ] || ! grep -q '^service' "$f"; then
    echo "$f does not end with its service" >&2
    exit 1
  fi
done
awk '/^service/ { exit } { print }' "$BENCH"
sed '$d' "$RELEASE"
echo
awk 's { print } /^service/ { s = 1 }' "$BENCH"
