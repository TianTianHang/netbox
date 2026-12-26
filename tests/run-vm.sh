#!/usr/bin/env bash
# Shared entry point for standard and scheduled GitHub Actions jobs.
set -euo pipefail
case "$1" in
  vm) minimum=60 ;;
  soak) minimum=7200 ;;
  *) exit 2 ;;
esac
[[ $2 == tun || $2 == tproxy ]]
test -c /dev/kvm
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
nix build --no-update-lock-file --out-link "$tmp/result" -L ".#$1-$2" 2>&1 | tee vm.log
cp "$tmp/result/resilience.log" resilience.log
# A wrong target or a smoke run must never count as a two-hour pass.
awk -v minimum="$minimum" '
  /rss_kib=/ {
    split($4,r,"="); split($5,f,"=")
    if (r[2]+0 > rss) rss=r[2]+0
    if (f[2]+0 > fds) fds=f[2]+0
    samples++
  }
  /traffic ok=/ {
    split($4,a,"="); split($5,b,"=")
    ok=a[2]+0; unavailable=b[2]+0
  }
  /completed cycles=/ {
    split($4,c,"="); split($5,t,"=")
    cycles=c[2]+0; elapsed=t[2]+0
  }
  /activated stage=upgrade / { upgraded=1 }
  /activated stage=rollback / && upgraded { rolled=1 }
  /upgrade and rollback passed/ && rolled { passed=1 }
  END {
    if (!passed || cycles < 2 || elapsed < minimum || samples < cycles+1 ||
        rss <= 0 || fds <= 0 || ok <= 0 ||
        (minimum >= 7200 && (cycles < 12 || samples < 120))) {
      print "Missing or incomplete VM evidence" > "/dev/stderr"
      exit 1
    }
    print "### net-box resilience"
    print ""
    print "| Duration (s) | Fault cycles | Samples | Peak RSS (KiB) | Peak open FDs | Upgrade and rollback |"
    print "| ---: | ---: | ---: | ---: | ---: | --- |"
    printf "| %d | %d | %d | %d | %d | passed |\n",elapsed,cycles,samples,rss,fds
    print ""
    printf "Background requests: %d succeeded, %d unavailable (includes injected outages).\n",ok,unavailable
  }
' resilience.log | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
