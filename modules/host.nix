{ config, pkgs, lib, netboxdPackage ? null, ... }:
let
  cfg = config.services.netbox;

  netboxdPkg =
    if netboxdPackage != null then netboxdPackage
    else
      pkgs.buildGoModule {
        pname = "netboxd";
        version = "0.1.0";
        src = lib.cleanSource ../.;
        subPackages = [ "cmd/netboxd" ];
        vendorHash = null;
      };

  # Pure, JSON-serializable settings passed into the container via specialArgs.
  # Only paths and non-secret options live here; key material is read at runtime
  # from inside dataDir (/var/lib/netbox), never from /nix/store.
  netboxSettings = {
    inherit (cfg)
      hostAddress
      localAddress
      dataDir
      managementPort
      proxyPort
      dnsPort
      fakeIPRange
      transparentMode
      bypassCIDRs
      extraProxiedCIDRs
      privateDomains
      privateDNSServers
      upstreamDNS
      reverseForwards
      ;

    vpn = {
      tailscale = {
        inherit (cfg.vpn.tailscale) enable loginServer authKeyFile extraArgs;
      };
      wireguard = {
        inherit (cfg.vpn.wireguard) enable configFile useUserspace;
      };
      easytier = {
        inherit (cfg.vpn.easytier) enable servers networkName networkSecretFile extraArgs;
      };
      extra = lib.mapAttrs (_: v: {
        inherit (v) enable interfacePrefixes staticCIDRs privateDomains;
      }) cfg.vpn.extra;
    };
  };

  containerInterface = "ve-netbox";

  reverseTCPPorts = map (r: r.hostPort) (builtins.filter (r: r.protocol == "tcp") cfg.reverseForwards);
  reverseUDPPorts = map (r: r.hostPort) (builtins.filter (r: r.protocol == "udp") cfg.reverseForwards);

  tableName = "netbox";
  fwmark = 803; # 0x323

  # Stage 1 skeleton: create an empty policy-routing skeleton and an empty nft table.
  # Stage 2 fills in full tproxy/tun redirect rules, readiness gate and masquerade rules.
  redirectStart = pkgs.writeShellScript "netbox-redirect-start" ''
    set -eu
    # Idempotent clean start
    ${pkgs.nftables}/bin/nft delete table inet ${tableName} 2>/dev/null || true
    ${pkgs.iproute2}/bin/ip rule del fwmark ${toString fwmark} table ${toString fwmark} 2>/dev/null || true

    # Allow asymmetric return packets from sing-box (src = fakeip/original target) arriving on ve-netbox
    if [ -e /proc/sys/net/ipv4/conf/${containerInterface}/rp_filter ]; then
      ${pkgs.procps}/bin/sysctl -q -w net.ipv4.conf.${containerInterface}.rp_filter=2 || true
    fi

    # Policy routing table pointing to container IP (main default route untouched)
    ${pkgs.iproute2}/bin/ip route replace ${cfg.localAddress}/32 dev ${containerInterface} scope link table ${toString fwmark}
    ${pkgs.iproute2}/bin/ip route replace default via ${cfg.localAddress} dev ${containerInterface} table ${toString fwmark}
    ${pkgs.iproute2}/bin/ip rule add priority 803 fwmark ${toString fwmark} table ${toString fwmark} 2>/dev/null || true

    ${pkgs.nftables}/bin/nft add table inet ${tableName}
  '';

  redirectStop = pkgs.writeShellScript "netbox-redirect-stop" ''
    ${pkgs.nftables}/bin/nft delete table inet ${tableName} 2>/dev/null || true
    ${pkgs.iproute2}/bin/ip rule del priority 803 fwmark ${toString fwmark} table ${toString fwmark} 2>/dev/null || true
    ${pkgs.iproute2}/bin/ip route flush table ${toString fwmark} 2>/dev/null || true
    exit 0
  '';

  netboxCli = pkgs.writeShellScriptBin "netbox" ''
    set -euo pipefail
    SYSTEMCTL="${pkgs.systemd}/bin/systemctl"
    CONTAINER_UNIT="container@netbox.service"
    REDIRECT_UNIT="netbox-redirect.service"
    URL="http://${cfg.localAddress}:${toString cfg.managementPort}"

    usage() {
      echo "Usage: netbox {on|off|status|ui}" >&2
      exit 1
    }

    cmd="''${1:-}"
    [ $# -gt 0 ] && shift || true

    case "$cmd" in
      on)
        "$SYSTEMCTL" start "$CONTAINER_UNIT"
        "$SYSTEMCTL" start "$REDIRECT_UNIT"
        echo "netbox transparent proxy: ON ($URL)"
        ;;
      off)
        "$SYSTEMCTL" stop "$REDIRECT_UNIT" || true
        if [ "''${1:-}" = "--stop-container" ]; then
          "$SYSTEMCTL" stop "$CONTAINER_UNIT" || true
        fi
        echo "netbox transparent proxy: OFF (direct connection restored)"
        ;;
      status)
        c_state=$("$SYSTEMCTL" is-active "$CONTAINER_UNIT" 2>/dev/null || true)
        r_state=$("$SYSTEMCTL" is-active "$REDIRECT_UNIT" 2>/dev/null || true)
        echo "container ($CONTAINER_UNIT): ''${c_state:-unknown}"
        echo "redirect  ($REDIRECT_UNIT): ''${r_state:-unknown}"
        echo "management UI: $URL"
        ;;
      ui)
        echo "$URL"
        if command -v xdg-open >/dev/null 2>&1 && [ -n "''${DISPLAY:-}''${WAYLAND_DISPLAY:-}" ]; then
          xdg-open "$URL" >/dev/null 2>&1 &
        fi
        ;;
      *)
        usage
        ;;
    esac
  '';
in
{
  # Upstream NixOS ships a DCIM/IPAM application module (services/web-apps/netbox.nix) that also
  # declares `services.netbox`. This project mandates `services.netbox` and `containers.netbox`
  # per its specification, so we explicitly disable the unrelated upstream DCIM module.
  disabledModules = [ "services/web-apps/netbox.nix" ];

  options.services.netbox = {
    enable = lib.mkEnableOption "netbox lightweight transparent proxy and mesh networking container";

    hostAddress = lib.mkOption {
      type = lib.types.str;
      default = "10.233.1.1";
      description = "Bare IPv4 address of the host side of the ve-netbox veth pair (must not include a CIDR suffix).";
    };

    localAddress = lib.mkOption {
      type = lib.types.str;
      default = "10.233.1.2";
      description = "Bare IPv4 address of the container side (eth0 inside the netbox container).";
    };

    dataDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/netbox";
      description = "Host directory bind-mounted into the container for persistent config, secrets and VPN state. Never stored in /nix/store.";
    };

    managementPort = lib.mkOption {
      type = lib.types.port;
      default = 9090;
      description = "Port on localAddress where netboxd serves the HTTP API and embedded Web UI.";
    };

    proxyPort = lib.mkOption {
      type = lib.types.port;
      default = 7895;
      description = "Port inside the container on which sing-box accepts transparently redirected TCP/UDP traffic.";
    };

    dnsPort = lib.mkOption {
      type = lib.types.port;
      default = 53;
      description = "DNS port listened on inside the container for local/hijacked DNS requests.";
    };

    fakeIPRange = lib.mkOption {
      type = lib.types.str;
      default = "198.18.0.0/15";
      description = "FakeIP IPv4 range used by sing-box.";
    };

    transparentMode = lib.mkOption {
      type = lib.types.enum [ "tproxy" "tun" ];
      default = "tproxy";
      description = ''
        How redirected packets are handed to sing-box inside the container.
        tproxy (default, recommended on standard NixOS kernels) preserves source/destination via IP_TRANSPARENT and supports UDP well.
        tun routes packets entering eth0 into sing-box's TUN interface (useful on kernels without CONFIG_NFT_TPROXY).
      '';
    };

    autoStart = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Whether container@netbox.service starts automatically at boot.";
    };

    bypassCIDRs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "0.0.0.0/8"
        "10.0.0.0/8"
        "127.0.0.0/8"
        "169.254.0.0/16"
        "172.16.0.0/12"
        "192.168.0.0/16"
        "224.0.0.0/4"
        "240.0.0.0/4"
      ];
      description = ''
        IPv4 CIDRs bypassed by host transparent proxy (RFC1918, loopback, link-local, multicast).
        Note: 100.64.0.0/10 (Tailscale CGNAT) is intentionally NOT bypassed on the host so that host traffic
        to mesh VPN IPs enters the container and is routed out tailscale0/wg*/et* by sing-box direct rules.
      '';
    };

    extraProxiedCIDRs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "CIDRs that must be proxied into the container even if they fall inside bypassCIDRs (e.g. VPN subnet-router 192.168.x.0/24 routes). Checked before bypassCIDRs.";
    };

    privateDomains = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ".ts.net" ];
      description = "Private DNS domain suffixes that resolve via privateDNSServers (never FakeIP) and route via direct VPN interfaces. netboxd extends this dynamically.";
    };

    privateDNSServers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "100.100.100.100" ];
      description = "Upstream DNS server IPs for privateDomains (e.g. Tailscale MagicDNS 100.100.100.100 or WireGuard internal DNS).";
    };

    upstreamDNS = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "223.5.5.5" "1.1.1.1" ];
      description = "Bootstrap/upstream IP DNS servers for sing-box non-FakeIP resolution (bare IPs avoid DNS loops).";
    };

    reverseForwards = lib.mkOption {
      type = lib.types.listOf (lib.types.submodule {
        options = {
          protocol = lib.mkOption {
            type = lib.types.enum [ "tcp" "udp" ];
            default = "tcp";
            description = "Transport protocol for the reverse mapping.";
          };
          listenPort = lib.mkOption {
            type = lib.types.port;
            description = "Port listened on the container's mesh/VPN interfaces.";
          };
          hostPort = lib.mkOption {
            type = lib.types.port;
            description = "Target port on the host (reached at hostAddress, e.g. SSH 22).";
          };
        };
      });
      default = [ ];
      example = [ { protocol = "tcp"; listenPort = 2222; hostPort = 22; } ];
      description = "Ports exposed on mesh/VPN interfaces inside the container and forwarded back to services on the host.";
    };

    vpn = {
      tailscale = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Enable the Tailscale adapter inside the netbox container.";
        };
        loginServer = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional custom control server (e.g. Headscale URL).";
        };
        authKeyFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          example = "/var/lib/netbox/secrets/tailscale-authkey";
          description = "Path inside dataDir containing the auth key. Read at runtime by netboxd/tailscaled, never placed in /nix/store.";
        };
        extraArgs = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          description = "Extra arguments passed to tailscale up.";
        };
      };

      wireguard = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Enable the WireGuard adapter inside the netbox container.";
        };
        configFile = lib.mkOption {
          type = lib.types.str;
          default = "${cfg.dataDir}/wireguard/wg0.conf";
          description = "WireGuard config file path inside dataDir (contains private key, mounted from host).";
        };
        useUserspace = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Use wireguard-go userspace TUN instead of kernel WireGuard (useful on kernels lacking CONFIG_WIREGUARD).";
        };
      };

      easytier = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Enable the EasyTier adapter inside the netbox container.";
        };
        servers = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          example = [ "tcp://public.easytier.cn:11010" ];
          description = "EasyTier peer/server endpoints.";
        };
        networkName = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "EasyTier network name (non-secret identifier).";
        };
        networkSecretFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          example = "/var/lib/netbox/secrets/easytier-secret";
          description = "File inside dataDir containing EasyTier network secret (read at runtime, never written to /nix/store).";
        };
        extraArgs = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          description = "Extra arguments for easytier-core.";
        };
      };

      extra = lib.mkOption {
        type = lib.types.attrsOf (lib.types.submodule {
          options = {
            enable = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = "Enable this custom VPN systemd unit.";
            };
            interfacePrefixes = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              example = [ "nb" "zt" ];
              description = "Interface name prefixes to watch via Netlink for direct CIDR injection.";
            };
            staticCIDRs = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              description = "Additional CIDRs to route direct regardless of netlink discovery.";
            };
            privateDomains = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              description = "Additional private DNS suffixes associated with this VPN.";
            };
            unit = lib.mkOption {
              type = lib.types.attrs;
              default = { };
              description = "Extra systemd service attrset defining the custom VPN daemon (runs inside the container).";
            };
          };
        });
        default = { };
        description = "Generic plugin interface for additional mesh/VPN daemons (ZeroTier, NetBird, custom tunnels).";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    boot.enableContainers = lib.mkDefault true;
    networking.nftables.enable = lib.mkDefault true;

    # Enable forwarding so container egress can be masqueraded, without touching host default route.
    boot.kernel.sysctl."net.ipv4.ip_forward" = lib.mkDefault 1;

    systemd.tmpfiles.rules = [
      "d ${cfg.dataDir} 0700 root root -"
      "d ${cfg.dataDir}/sing-box 0750 root root -"
      "d ${cfg.dataDir}/wireguard 0700 root root -"
    ];

    # Defense in depth: NixOS containers module already adds NM_UNMANAGED=1 for v[eb]-*.
    services.udev.extraRules = ''
      # netbox: never hand container veth interfaces to NetworkManager
      SUBSYSTEM=="net", KERNEL=="${containerInterface}", ENV{NM_UNMANAGED}="1"
    '';

    # Allow only reverseForwards target ports from container to host on ve-netbox (when firewall enabled).
    networking.firewall.interfaces.${containerInterface} = {
      allowedTCPPorts = reverseTCPPorts;
      allowedUDPPorts = reverseUDPPorts;
    };

    containers.netbox = {
      autoStart = cfg.autoStart;
      privateNetwork = true;
      privateUsers = "no";
      enableTun = true;
      hostAddress = cfg.hostAddress;
      localAddress = cfg.localAddress;
      additionalCapabilities = [ "CAP_NET_ADMIN" "CAP_NET_RAW" "CAP_NET_BIND_SERVICE" ];

      bindMounts."/var/lib/netbox" = {
        hostPath = cfg.dataDir;
        mountPoint = "/var/lib/netbox";
        isReadOnly = false;
      };
      bindMounts."/dev/net/tun" = {
        hostPath = "/dev/net/tun";
        mountPoint = "/dev/net/tun";
        isReadOnly = false;
      };

      specialArgs = {
        inherit netboxSettings;
        netboxdPackage = netboxdPkg;
      };

      config = {
        imports = [ ./container.nix ];
      };
    };

    # Lifecycle-bound redirect service: starts after container@netbox.service, torn down via BindsTo on stop/crash.
    systemd.services.netbox-redirect = {
      description = "netbox host transparent redirect rules (bound to netbox container)";
      after = [ "container@netbox.service" "network.target" ];
      requires = [ "container@netbox.service" ];
      bindsTo = [ "container@netbox.service" ];
      partOf = [ "container@netbox.service" ];
      wantedBy = [ "container@netbox.service" ];

      script = ''
        ${redirectStart}
      '';
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStopPost = [ "${redirectStop}" ];
      };
    };

    environment.systemPackages = [ netboxCli netboxdPkg ];
  };
}
