#!/usr/bin/env bash
# Run on a disposable Linux runner. Build as the runner user, without sudo.
set -euo pipefail
go mod verify
go vet -mod=readonly ./...
git diff --exit-code -- go.mod go.sum

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sudo modprobe tun
sudo modprobe dummy
test -c /dev/net/tun
for tool in ip nft wireguard-go wg; do
  command -v "$tool"
done

run_test() {
  local pkg=$1 name=$2
  echo "::group::$pkg/$name"
  go test -mod=readonly -c -o "$tmp/$pkg.test" "./internal/$pkg"
  sudo unshare --net --pid --fork --mount-proc --kill-child \
    env PATH="$PATH" NETBOX_TEST_NETLINK=1 NETBOX_TEST_WIREGUARD=1 \
    bash -ec 'ip link set lo up; exec "$@"' -- \
    "$tmp/$pkg.test" -test.v -test.timeout=90s -test.run="^$name$" | tee "$tmp/$pkg.log"
  # A skipped test or stale -run filter also exits zero.
  grep -Fq -- "--- PASS: $name (" "$tmp/$pkg.log"
  echo '::endgroup::'
}

run_test plane TestLinuxPolicy
run_test netwatch TestWatcherLiveNetlinkIntegration
run_test dnsguard TestActivatedGuard
run_test singbox TestInnerGuardLinuxPolicy
run_test vpn TestWireGuardUserspaceRecovery
