# Pure nftables rule text builders shared by host.nix, container.nix and flake checks.
# Keep these rules IPv4-only and fail-open: removing the tables restores direct routing.
{ lib }:

let
  ipv4Set = vals: "{ ${lib.concatStringsSep ", " (lib.unique vals)} }";

  # Address prefixes that must never be transparently intercepted inside the container.
  # Note: RFC1918/private CIDRs are NOT excluded here on purpose, because host extraProxiedCIDRs
  # may intentionally steer specific private subnets (e.g. VPN subnet routers) into netbox.
  # Host egress interfaces are never re-intercepted because we only match iifname eth0.
  innerExcludeAddrs = hostAddress: localAddress: [
    hostAddress
    localAddress
    "127.0.0.0/8"
    "224.0.0.0/4"
    "255.255.255.255"
  ];
in
{
  # Host-side table inet netbox:
  # - output (type route): marks host-originated IPv4 TCP/UDP (plus DNS 53 before RFC1918 bypass so
  #   host FakeIP works even when /etc/resolv.conf points at a LAN router, without editing resolv.conf).
  #   Setting oifname { lo, ve-net-box } return prevents touching loopback/host-local or container traffic.
  # - prerouting: strips fwmark from packets arriving FROM ve-net-box so hairpin/forwarded container
  #   traffic never re-matches host fwmark 803 policy routing (critical anti-loop rule).
  # - postrouting: masquerades container-originated forwarded egress on ANY non-ve-net-box/non-lo interface
  #   (does not hardcode eth0/wlan0, so switching networks via nmtui keeps working).
  mkHostTable =
    { containerInterface
    , hostAddress
    , localAddress
    , fakeIPRange
    , fwmark ? 803
    , bypassCIDRs ? [ ]
    , extraProxiedCIDRs ? [ ]
    , interceptDNS ? true
    }:
    let
      mark = "meta mark set ${toString fwmark}";
      extraLines = lib.optionalString (extraProxiedCIDRs != [ ]) ''
        ip daddr ${ipv4Set extraProxiedCIDRs} counter ${mark} accept
      '';
      dnsLines = lib.optionalString interceptDNS ''
        udp dport 53 counter ${mark} accept
        tcp dport 53 counter ${mark} accept
      '';
      bypassLines = lib.optionalString (bypassCIDRs != [ ]) ''
        ip daddr ${ipv4Set bypassCIDRs} counter return
      '';
    in
    ''
      table inet netbox {
        chain output {
          type route hook output priority mangle; policy accept;
          oifname { "lo", "${containerInterface}" } return
          meta nfproto != ipv4 return
          ip daddr { ${hostAddress}, ${localAddress}, 255.255.255.255 } return
          ${extraLines}${dnsLines}${bypassLines}ip daddr ${fakeIPRange} counter ${mark} accept
          meta l4proto { tcp, udp } counter ${mark} accept
        }

        chain prerouting {
          type filter hook prerouting priority mangle; policy accept;
          iifname "${containerInterface}" meta mark set 0
        }

        chain postrouting {
          type nat hook postrouting priority srcnat; policy accept;
          iifname "${containerInterface}" oifname != "${containerInterface}" oifname != "lo" masquerade
        }
      }
    '';

  # Container-side table inet netbox-in (inside netbox's network namespace only):
  # Only touches packets physically arriving on eth0 (from host policy routing). Locally originated
  # sing-box/direct/VPN traffic traverses OUTPUT (not PREROUTING on eth0), so it can never loop back
  # into interception. Packets addressed to container's own IPs (localAddress, hostAddress) also bypass
  # interception so local sockets (netboxd, dns-in, sing-box upstream replies) work normally.
  #
  # tproxy mode: mark 804 + tproxy ip to 127.0.0.1:<proxyPort>, paired with
  #              `ip rule fwmark 804 table 804` + `local 0.0.0.0/0 dev lo table 804`.
  # tun mode:    mark 805, paired with `ip rule fwmark 805 table 805` + `default dev nb-tun table 805`
  #              (sing-box tun inbound uses auto_route=false, strict_route=false so it owns no rules).
  mkInnerTable =
    { transparentMode
    , innerInterface ? "eth0"
    , hostAddress
    , localAddress
    , proxyPort
    , tproxyMark ? 804
    , tunMark ? 805
    }:
    let
      actionLine =
        if transparentMode == "tproxy" then
          "meta l4proto { tcp, udp } meta mark set ${toString tproxyMark} tproxy ip to 127.0.0.1:${toString proxyPort} counter"
        else
          "meta l4proto { tcp, udp } meta mark set ${toString tunMark} counter";
    in
    ''
      table inet netbox-in {
        comment "net-box:proxy"
        chain prerouting {
          type filter hook prerouting priority mangle; policy accept;
          iifname != "${innerInterface}" return
          meta nfproto != ipv4 return
          meta mark 1000-4999 return
          ip daddr ${ipv4Set (innerExcludeAddrs hostAddress localAddress)} return
          ${actionLine}
        }
      }
    '';
}
