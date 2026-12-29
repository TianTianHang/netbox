#!/usr/bin/env bash
# Only run inside tests/vm.nix. The peer namespace is the entire test Internet.
set -Eeuo pipefail
trap 'echo "Integration failed at line $LINENO: $BASH_COMMAND" >&2' ERR
test -e /etc/net-box-ci-guest
umask 077
api=http://10.233.1.2:9090
private=http://10.42.0.1:8080
public=http://203.0.113.10:8080
protected=http://203.0.113.11:8080
data=/var/lib/net-box

get() { curl --noproxy '*' -fsS --max-time 3 "$@"; }
expect() {
  local want=$1 got
  shift
  got=$("$@") || { echo "Command failed: $* ($got)" >&2; return 1; }
  if [[ $got != "$want" ]]; then
    echo "Expected '$want' from $*, got '$got'" >&2
    return 1
  fi
}
eventually() {
  local deadline=$((SECONDS + 50))
  until "$@"; do
    if (( SECONDS >= deadline )); then
      echo "Timed out waiting for $*" >&2
      return 1
    fi
    sleep 1
  done
}
blocked() {
  local rc=0
  # A timeout alone cannot prove packets stayed off the WAN.
  ip netns exec peer nft -f - <<'NFT'
table inet audit {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "wan1" ip daddr { 10.42.0.1, 203.0.113.11 } tcp dport 8080 counter
  }
}
NFT
  curl --noproxy '*' -s --max-time 2 "$1" || rc=$?
  [[ $rc == 28 ]] || { echo "Expected $1 to time out, curl returned $rc"; exit 1; }
  ip netns exec peer nft list chain inet audit input | grep -F 'counter packets 0 bytes 0'
  ip netns exec peer nft delete table inet audit
}
active() {
  get "$api/api/v1/summary" | grep -F "L3: 10.42.0.0/24 -> $1"
}
dns() { dig +short +tries=1 +time=3 @203.0.113.10 "$1" A; }
identity() {
  get "$api/api/v1/status" | jq -ce '.sing_box | select(.running and .last_apply_ok) | [.main_pid,.reload_count]'
}
check_path() {
  local src=10.98.$2.2
  eventually active "$1"
  eventually expect "$src" get "$private"
  eventually expect "$src" get "$public"
  expect "$src" dns "$3.corp.test"
}
udp_forward() {
  python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(3)
    s.connect(("10.233.1.2", 18080))
    s.send(b"net-box")
    assert s.recv(64) == b"net-box"
PY
}

echo "Setting up an offline WAN, two WireGuard peers and a reachable leak detector"
ip netns add peer
ip -n peer link set lo up
ip link add wan0 type veth peer name wan1 netns peer
ip addr add 192.0.2.1/30 dev wan0
ip link set wan0 up
ip -n peer addr add 192.0.2.2/30 dev wan1
ip -n peer link set wan1 up
for addr in 203.0.113.10 203.0.113.11 10.42.0.1; do
  ip -n peer addr add "$addr/32" dev lo
  ip route add "$addr/32" via 192.0.2.2
done
ip route add default via 192.0.2.2 metric 500
ip -4 route show default > /tmp/before.routes
cp /etc/resolv.conf /tmp/before.resolv
mkdir -p "$data"/{wireguard,sing-box}
cd "$data/wireguard"
for id in 1 2; do
  wg genkey > "client$id"
  wg genkey > "/run/peer$id.key"
  wg pubkey < "/run/peer$id.key" > "peer$id.pub"
  # Keep the encrypted transport socket on the host, move only the interface.
  ip link add "peer$id" type wireguard
  wg set "peer$id" listen-port "5182$id" private-key "/run/peer$id.key" \
    peer "$(wg pubkey < "client$id")" allowed-ips "10.98.$id.2/32"
  ip link set "peer$id" netns peer
  ip -n peer addr add "10.98.$id.1/24" dev "peer$id"
  ip -n peer link set "peer$id" up
done
ip netns exec peer python3 "$1" peer > /tmp/peer.log 2>&1 &
peer_pid=$!
python3 "$1" host > /tmp/host.log 2>&1 &
host_pid=$!
traffic_pid=
cleanup() {
  if [[ -n $traffic_pid ]]; then kill "$traffic_pid" 2>/dev/null || true; fi
  kill "$peer_pid" "$host_pid" 2>/dev/null || true
  cat /tmp/{peer,host}.log
}
trap cleanup EXIT
eventually expect 192.0.2.1 get "$public"
expect 192.0.2.1 get "$private"
blocked "$protected"

echo "Starting the actual container and checking management access"
systemctl start container@net-box
eventually get "$api/healthz"
eventually active primary
eventually systemctl is-active net-box-redirect.service
get "$api/" | grep -F 'net-box 控制台' > /dev/null
expect 403 curl -sS -o /dev/null -w '%{http_code}' -H 'Host: invalid.test' "$api/"
expect 403 curl -sS -o /dev/null -w '%{http_code}' -X POST "$api/api/v1/reconcile"
net-box status | grep -F 'inner plane: ready'
expect 10.233.1.2 get http://10.233.1.2:18080
get -H 'X-Net-Box: 1' -H 'Content-Type: application/json' \
  -d '{"protocol":"udp","listen_port":18080,"host_port":18081}' "$api/api/v1/forwards"
udp_forward

echo "Proxy over VPN: primary-only SOCKS5 endpoint and separate HTTP origin"
ip netns add origin
ip -n origin link set lo up
ip -n peer addr add 10.43.0.1/32 dev lo
ip -n peer link add relay0 type veth peer name origin0 netns origin
ip -n peer addr add 203.0.113.13/30 dev relay0
ip -n peer link set relay0 up
ip -n origin addr add 203.0.113.14/30 dev origin0
ip -n origin link set origin0 up
ip route add 10.43.0.1/32 via 192.0.2.2
ip route add 203.0.113.14/32 via 192.0.2.2
ip netns exec origin python3 "$1" origin >/tmp/origin.log 2>&1 &
origin_pid=$!
ip netns exec peer python3 "$1" relay >/tmp/relay.log 2>&1 &
relay_pid=$!
ip netns exec peer nft -f - <<'NFT'
table inet relay_guard {
  chain ingress {
    type filter hook prerouting priority raw; policy accept;
    iifname != "peer1" ip daddr 10.43.0.1 tcp dport 1081 counter drop
    ip daddr 203.0.113.14 tcp dport 8080 counter drop
  }
}
NFT
origin_url=http://203.0.113.14:8080
relay_route() {
  get "$api/api/v1/summary" | grep -F "L3: 10.43.0.1/32 -> $1"
}
relay_unavailable() {
  local rc=0
  get "$origin_url" >/dev/null || rc=$?
  case "$rc" in
    7|28|52|56) echo "Proxy over VPN: request failed as expected (curl $rc)" ;;
    *) echo "Unexpected curl status $rc"; return 1 ;;
  esac
}
cat > "$data/sing-box/outbounds.json" <<'JSON'
{"outbounds":[{"type":"socks","tag":"private-relay","server":"10.43.0.1","server_port":1081,"version":"5"}],"final":"private-relay"}
JSON
net-box reload
eventually relay_route primary
eventually expect 203.0.113.13 get "$origin_url"
relay_baseline=$(identity)
echo "Proxy over VPN: origin saw relay 203.0.113.13, disabling SOCKS only"
ip netns exec peer nft -f - <<'NFT'
table inet relay_fault {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "peer1" ip daddr 10.43.0.1 tcp dport 1081 counter reject with tcp reset
  }
}
NFT
relay_unavailable
ip netns exec peer nft list chain inet relay_fault input | grep -E 'counter packets [1-9]'
relay_route primary
expect 10.98.1.2 get "$private"
ip netns exec peer nft delete table inet relay_fault
expect 203.0.113.13 get "$origin_url"
echo "Proxy over VPN: relay recovered, cutting primary WireGuard"
ip -n peer link set peer1 down
eventually active backup
eventually relay_route blocked
expect 10.98.2.2 get "$private"
relay_unavailable
ip -n peer link set peer1 up
eventually relay_route primary
eventually expect 203.0.113.13 get "$origin_url"
expect "$relay_baseline" identity
ip netns exec peer nft list chain inet relay_guard ingress | tee /tmp/relay.guard
expect 2 grep -c 'counter packets 0 bytes 0' /tmp/relay.guard
cat /tmp/relay.log
echo "Proxy over VPN passed: primary-only, relay outage, VPN outage, recovery and zero bypass"
kill "$origin_pid" "$relay_pid"
ip netns exec peer nft delete table inet relay_guard

echo "Loading a test SOCKS5 upstream behind the tunnels"
cat > "$data/sing-box/outbounds.json" <<'JSON'
{"outbounds":[{"type":"socks","tag":"test","server":"10.42.0.1","server_port":1080,"version":"5"}],"final":"test"}
JSON
net-box reload
check_path primary 1 initial
expect 10.98.1.2 get "$protected"
python3 "$1" reuse
dns public.test | grep -E '^198\.(18|19)\.'
baseline=$(identity)
echo "Pausing and resuming a single managed VPN"
net-box vpn primary off
check_path backup 2 manual
net-box vpn primary on
check_path primary 1 resumed
expect "$baseline" identity
echo "Losing primary, restoring primary, losing both"
ip -n peer link set peer1 down
check_path backup 2 failover
ip -n peer link set peer1 up
check_path primary 1 recovered
expect "$baseline" identity
ip -n peer link set peer1 down
ip -n peer link set peer2 down
eventually active blocked
blocked "$private"
ip -n peer link set peer2 up
check_path backup 2 restored

echo "Pausing the proxy, then stopping the container and checking guard behavior"
net-box off
expect 192.0.2.1 get "$public"
expect 192.0.2.1 dns real.test
blocked "$protected"
expect 10.98.2.2 get "$private"
expect 10.98.2.2 dns paused.corp.test
net-box stop
expect 192.0.2.1 get "$public"
blocked "$protected"
blocked "$private"
dig +tries=1 +time=4 @203.0.113.10 stopped.corp.test A | grep 'status: REFUSED'
expect 192.0.2.1 dns public.test
ip -n peer link set peer1 up
net-box on
check_path primary 1 restarted
udp_forward
# shellcheck source=tests/resilience.sh
source "$2"
exercise_faults "$3"
upgrade_rollback
get -H 'X-Net-Box: 1' -X DELETE "$api/api/v1/forwards?protocol=udp&listen_port=18080"
ip -4 route show default | diff -u /tmp/before.routes -
diff -u /tmp/before.resolv /etc/resolv.conf
echo "net-box integration passed"
