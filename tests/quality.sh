#!/usr/bin/env bash
# Run from the repository root. Compare independent unit/privileged test inventories.
set -euo pipefail
export LC_ALL=C
out=${QUALITY_REPORT:-$(mktemp -d)}
mkdir -p "$out"
echo "Report directory: $out"
actionlint
shellcheck -S error tests/*.sh
export SING_BOX_BIN
SING_BOX_BIN=$(command -v sing-box)
unset NETBOX_TEST_NETLINK NETBOX_TEST_WIREGUARD
go test -mod=readonly -count=1 -coverprofile="$out/coverage.out" -json ./... \
  | tee "$out/tests.jsonl" \
  | jq --unbuffered -j 'select(.Action == "output") | .Output'
go tool cover -func="$out/coverage.out" > "$out/functions.txt"
go tool cover -html="$out/coverage.out" -o "$out/coverage.html"
jq -r 'select(.Action == "skip" and .Test) |
  [(.Package | sub("^netbox/internal/"; "")), .Test] | join(" ")' \
  "$out/tests.jsonl" | sort > "$out/skipped.txt"
test -s tests/kernel-cases.txt
diff -u tests/kernel-cases.txt "$out/skipped.txt"
passed=$(jq -r 'select(.Action == "pass" and .Test) | .Test' "$out/tests.jsonl" | wc -l)
test "$passed" -gt 0
{
  echo '### Go unit tests (unprivileged)'
  echo
  echo "$passed passed, $(wc -l < "$out/skipped.txt") delegated to isolated Linux tests."
  echo
  echo '~~~text'
  tail -1 "$out/functions.txt"
  echo '~~~'
} | tee -a "${GITHUB_STEP_SUMMARY:-$out/summary.md}"
git diff --exit-code -- go.mod go.sum
