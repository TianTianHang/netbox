#!/usr/bin/env bash
# Sourced only by the isolated NixOS guest, after the first restart.
test -e /etc/net-box-ci-guest || exit 1

record() {
  echo "resilience t=${SECONDS}s $*" | tee -a /tmp/resilience.log
}

check_guards() {
  ip netns exec peer nft list chain inet sustained input |
    grep -Fq 'counter packets 0 bytes 0'
  ip -4 route show default | diff -u /tmp/before.routes -
  diff -u /tmp/before.resolv /etc/resolv.conf
}

# Sample both daemons from the VM host. A PID change or a large growth
# relative to the warm state fails the run even if traffic later recovers.
sample() {
  local pid rss=0 fds=0
  expect "$initial" identity
  expect "$pids" pgrep -x 'netboxd|sing-box'
  for pid in $pids; do
    rss=$((rss + $(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status")))
    fds=$((fds + $(ls -1 "/proc/$pid/fd" | wc -l)))
  done
  record "cycle=$cycle rss_kib=$rss fds=$fds"
  if (( cycle == 0 )); then
    warm_rss=$rss
    warm_fds=$fds
  fi
  (( rss <= warm_rss + 131072 && fds <= warm_fds + 96 ))
  udp_forward
  check_guards
}

# Keep sending requests even while both paths are down. Failed connections
# are expected at that point, but a response from the direct WAN never is.
traffic() {
  local url src ok=0 missed=0
  while [[ ! -e /tmp/traffic.stop ]]; do
    for url in "$private" "$protected"; do
      if src=$(curl --noproxy '*' -fs --max-time 1 "$url"); then
        [[ $src == 10.98.1.2 || $src == 10.98.2.2 ]] || {
          echo "Unexpected egress $src for $url" >&2
          return 1
        }
        ok=$((ok + 1))
      else
        missed=$((missed + 1))
      fi
    done
    sleep 1
  done
  record "traffic ok=$ok unavailable=$missed"
  (( ok > 0 ))
}

exercise_faults() {
  local duration=$1 start=$SECONDS cycle=0 initial pids warm_rss warm_fds next label
  initial=$(identity)
  pids=$(pgrep -x 'netboxd|sing-box')
  [[ $(wc -w <<< "$pids") == 2 ]]
  # Keep this counter live across transitions, including retry windows.
  ip netns exec peer nft -f - <<'NFT'
table inet sustained {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "wan1" ip daddr { 10.42.0.1, 203.0.113.11 } counter
  }
}
NFT
  sample
  traffic &
  traffic_pid=$!
  while (( cycle < 2 || SECONDS - start < duration )); do
    cycle=$((cycle + 1))
    record "cycle=$cycle losing primary"
    ip -n peer link set peer1 down
    check_path backup 2 "fail-$cycle"
    record "cycle=$cycle losing both"
    ip -n peer link set peer2 down
    eventually active blocked
    blocked "$private"
    record "cycle=$cycle restoring backup then primary"
    ip -n peer link set peer2 up
    check_path backup 2 "backup-$cycle"
    ip -n peer link set peer1 up
    check_path primary 1 "recover-$cycle"
    expect 10.98.1.2 get "$protected"
    sample
    # The long profile also exercises uninterrupted operation between faults.
    next=$((SECONDS + (duration > 60 ? 240 : 2)))
    while (( SECONDS < next && SECONDS - start < duration )); do
      sleep "$((duration > 60 ? 15 : 1))"
      label="steady-$cycle-$SECONDS"
      expect 10.98.1.2 get "$private"
      expect 10.98.1.2 get "$public"
      expect 10.98.1.2 dns "$label.corp.test"
      sample
    done
    kill -0 "$traffic_pid"
  done
  touch /tmp/traffic.stop
  wait "$traffic_pid"
  traffic_pid=
  check_guards
  record "completed cycles=$cycle elapsed=$((SECONDS - start))s"
}

activate_generation() {
  local target=$1 stage=$2
  expect "$target" readlink -f "$profile"
  "$target/bin/switch-to-configuration" test
  expect "$target" readlink -f /run/current-system
  net-box on
  check_path backup 2 "$stage"
  get "$api/api/v1/status" | jq -e '
    any(.vpn[]; .name == "primary" and .desired == false) and
    any(.reverse_forwards[]; .protocol == "UDP" and .listen_port == 18080 and .source == "api")'
  expect 10.233.1.2 get http://10.233.1.2:18080
  udp_forward
  check_guards
  record "activated stage=$stage system=$target"
}

upgrade_rollback() {
  local profile=/nix/var/nix/profiles/system original upgrade rc=0
  original=$(readlink -f /run/current-system)
  upgrade=$(readlink -f "$original/specialisation/upgrade")
  [[ "$upgrade" != "$original" && -x "$upgrade/bin/switch-to-configuration" ]]
  test ! -e /etc/net-box-ci-upgraded
  net-box vpn primary off
  check_path backup 2 before-upgrade
  net-box stop
  nix-env --profile "$profile" --set "$original"
  nix-env --profile "$profile" --set "$upgrade"
  activate_generation "$upgrade" upgrade
  test -e /etc/net-box-ci-upgraded
  expect 10.233.1.2 get http://10.233.1.2:18082

  net-box stop
  nix-env --profile "$profile" --rollback
  activate_generation "$original" rollback
  test ! -e /etc/net-box-ci-upgraded
  get "$api/api/v1/forwards" | jq -e 'all(.forwards[]; .listen_port != 18082)'
  # Require connection failure, not an HTTP error or a timeout.
  get http://10.233.1.2:18082 || rc=$?
  [[ $rc == 7 ]]
  net-box vpn primary on
  check_path primary 1 after-rollback
  check_guards
  record "upgrade and rollback passed"
}
