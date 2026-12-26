#!/usr/bin/env bash
set -euo pipefail
BROWSER_REPORT=${BROWSER_REPORT:-$(mktemp -d)}
export BROWSER_REPORT
mkdir -p "$BROWSER_REPORT"
echo "Browser report directory: $BROWSER_REPORT"
go test -mod=readonly -tags=browser -count=1 -v -timeout=3m \
  -run '^TestConsoleBrowser$' ./internal/web | tee "$BROWSER_REPORT/test.log"
grep -Fq -- '--- PASS: TestConsoleBrowser (' "$BROWSER_REPORT/test.log"
