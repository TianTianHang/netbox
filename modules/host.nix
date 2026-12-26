{ config, pkgs, lib, netboxdPackage ? null, ... }:

let
  cfg = config.services.net-box;

  netboxdPkg =
    if netboxdPackage != null then netboxdPackage
    else import ./package.nix { inherit pkgs; };

  # Pure, JSON-serializable settings passed into the container via specialArgs.
  # Only paths and non-secret options live here; key material is read at runtime
  # from inside dataDir (/var/lib/net-box), never from /nix/store.
  netboxSettings = {
    inherit (cfg)
      hostAddress
      localAddress
      dataDir
      managementPort
      remoteManagement
      routing
      proxyPort
      dnsPort
      fakeIPRange
      transparentMode
      tunAddress
      interceptDNS
      bypassCIDRs
      extraProxiedCIDRs
      privateDomains
      privateDNSServers
      upstreamDNS
      reverseForwards
      ;

    vpn = {
      tailscale = {
        inherit (cfg.vpn.tailscale) enable loginServer authKeyFile acceptRoutes extraArgs;
      };
      wireguard = {
        inherit (cfg.vpn.wireguard) enable configFile useUserspace interfaceName;
      };
      easytier = {
        inherit (cfg.vpn.easytier) enable servers networkName networkSecretFile ipv4 devName extraArgs;
      };
      extra = lib.mapAttrs (_: v: {
        managed = v.unit != { };
        inherit (v) enable interfacePrefixes staticCIDRs privateDomains;
      }) cfg.vpn.extra;
    };
  };

  containerInterface = "ve-net-box";
  innerInterface = "eth0";

  reverseTCPPorts = map (r: r.hostPort) (builtins.filter (r: r.protocol == "tcp") cfg.reverseForwards);
  reverseUDPPorts = map (r: r.hostPort) (builtins.filter (r: r.protocol == "udp") cfg.reverseForwards);

  tableName = "netbox";
  innerTableName = "netbox-in";
  innerTproxyTable = 804;
  innerTunTable = 805;
  modeIsTproxy = if cfg.transparentMode == "tproxy" then "1" else "0";
  innerTableNum = if cfg.transparentMode == "tproxy" then innerTproxyTable else innerTunTable;

  disableFlag = "/run/net-box/redirect-disabled";

  hostSettings = pkgs.writeText "net-box-host.json" (builtins.toJSON {
    host_address = cfg.hostAddress;
    local_address = cfg.localAddress;
    management_port = cfg.managementPort;
    dns_port = cfg.dnsPort;
    nft_bin = nft;
    systemctl_bin = systemctl;
    upstream_dns = cfg.upstreamDNS;
    fakeip_range = cfg.fakeIPRange;
    bypass_cidrs = cfg.bypassCIDRs;
    extra_proxied_cidrs = cfg.extraProxiedCIDRs;
    intercept_dns = cfg.interceptDNS;
    private_domains = cfg.privateDomains ++ lib.concatMap (v: v.privateDomains) (lib.attrValues cfg.vpn.extra);
    inherit (cfg) routing;
  });
  plane = "${netboxdPkg}/bin/netbox-plane -config ${hostSettings}";

  ip = "${pkgs.iproute2}/bin/ip";
  ss = "${pkgs.iproute2}/bin/ss";
  nft = "${pkgs.nftables}/bin/nft";
  sysctl = "${pkgs.procps}/bin/sysctl";
  nsenter = "${pkgs.util-linux}/bin/nsenter";
  systemctl = "${pkgs.systemd}/bin/systemctl";
  grep = "${pkgs.gnugrep}/bin/grep";
  awk = "${pkgs.gawk}/bin/awk";
  curl = "${pkgs.curl}/bin/curl";
  mkdir = "${pkgs.coreutils}/bin/mkdir";
  rm = "${pkgs.coreutils}/bin/rm";
  mv = "${pkgs.coreutils}/bin/mv";
  date = "${pkgs.coreutils}/bin/date";
  sleep = "${pkgs.coreutils}/bin/sleep";

  # Proxy shutdown preserves VPN dispatch, egress NAT and destination guards.
  redirectStop = pkgs.writeShellScript "net-box-redirect-stop" ''
    if ${innerCheck}; then exec ${plane} -ready; fi
    exec ${plane}
  '';

  # Verifies the inner container data plane without generating any probe network traffic:
  #  1. container@net-box.service is active and a child of nspawn MainPID is in a distinct network
  #     namespace (note: nspawn MainPID itself stays in the host's network namespace!);
  #  2. sing-box TCP tproxy listener is bound on proxyPort inside container netns;
  #  3. container net-box-net ruleset (inet netbox-in) and policy route table (804/805) are present;
  #  4. in tun mode, nb-tun exists and table 805 routes to it.
  innerCheck = pkgs.writeShellScript "net-box-inner-check" ''
    set -u
    cstate=$(${systemctl} is-active container@net-box.service 2>/dev/null || true)
    [ "$cstate" = "active" ] || exit 1

    cpid=$(${systemctl} show -p MainPID --value container@net-box.service 2>/dev/null || echo 0)
    case "$cpid" in
      ""|*[!0-9]*) exit 1 ;;
    esac
    [ "$cpid" -gt 1 ] 2>/dev/null || exit 1
    [ -e "/proc/$cpid/ns/net" ] || exit 1

    self_net=$(readlink /proc/self/ns/net 2>/dev/null || true)
    ns_pid=""
    for child in $(${pkgs.procps}/bin/pgrep -P "$cpid" 2>/dev/null || true); do
      if [ -e "/proc/$child/ns/net" ]; then
        c_net=$(readlink "/proc/$child/ns/net" 2>/dev/null || true)
        if [ -n "$c_net" ] && [ "$c_net" != "$self_net" ]; then
          ns_pid="$child"
          break
        fi
      fi
    done
    [ -n "$ns_pid" ] || exit 1

    ${nsenter} -t "$ns_pid" -n -- ${nft} list table inet ${innerTableName} >/dev/null 2>&1 || exit 1

    ${nsenter} -t "$ns_pid" -n -- ${ss} -H -ltn 2>/dev/null \
      | ${awk} -v p=":${toString cfg.proxyPort}" '$4 ~ p"$" { found=1 } END { exit !found }' || exit 1

    if [ "${modeIsTproxy}" = "1" ]; then
      ${nsenter} -t "$ns_pid" -n -- ${ip} route show table ${toString innerTableNum} 2>/dev/null \
        | ${grep} -q 'local' || exit 1
    else
      ${nsenter} -t "$ns_pid" -n -- ${ip} link show dev nb-tun >/dev/null 2>&1 || exit 1
      ${nsenter} -t "$ns_pid" -n -- ${ip} route show table ${toString innerTableNum} 2>/dev/null \
        | ${grep} -q 'nb-tun' || exit 1
    fi

    exit 0
  '';

  # Host redirect loader with readiness gate + fail-open cleanup trap.
  # If the container sing-box/net-box-net data plane never becomes ready (or kernel lacks NFT_TPROXY
  # in tproxy mode), this script exits non-zero WITHOUT leaving half-installed host rules.
  redirectStart = pkgs.writeShellScript "net-box-redirect-start" ''
    set -euo pipefail
    ${mkdir} -p /run/net-box

    if [ -e "${disableFlag}" ]; then
      echo "netbox: transparent redirect disabled via ${disableFlag}; keeping destination guards" >&2
      exit 1
    fi

    trap '${redirectStop}' EXIT

    deadline=$(( $(${date} +%s) + ${toString cfg.redirectTimeoutSec} ))
    echo "netbox: waiting (max ${toString cfg.redirectTimeoutSec}s) for container data plane on ${cfg.localAddress}:${toString cfg.proxyPort}..."

    while true; do
      if [ -e "${disableFlag}" ]; then
        echo "netbox: off flag appeared during readiness wait; aborting" >&2
        exit 1
      fi
      # sing-box can accept traffic before netboxd's first netlink snapshot.
      # Use the same deadline for both. An empty route set is valid.
      if ${innerCheck} &&
         ${curl} --noproxy '*' -fsS --max-time 2 "http://${cfg.localAddress}:${toString cfg.managementPort}/api/v1/plane" |
           ${pkgs.jq}/bin/jq -e 'has("routes") and ((.error // "") == "")' >/dev/null; then
        break
      fi
      if [ "$(${date} +%s)" -ge "$deadline" ]; then
        echo "netbox: data plane not ready within ${toString cfg.redirectTimeoutSec}s; keeping destination guards" >&2
        exit 1
      fi
      ${sleep} 0.5
    done

    cstate=$(${systemctl} is-active container@net-box.service 2>/dev/null || true)
    [ "$cstate" = "active" ] || { echo "netbox: container stopped during setup ($cstate)" >&2; exit 1; }
    [ ! -e "${disableFlag}" ] || { echo "netbox: disabled before commit; aborting" >&2; exit 1; }

    # Per-interface sysctls on ve-net-box only:
    # - rp_filter=2 (loose): sing-box tproxy replies arrive with source = original public target IP
    # - accept_local=1: tolerate replies whose source happens to match a host local IP
    # - send_redirects=0 / accept_redirects=0: keep policy-routed veth path clean
    if [ -d /proc/sys/net/ipv4/conf/${containerInterface} ]; then
      ${sysctl} -q -w net.ipv4.conf.${containerInterface}.rp_filter=2 || true
      ${sysctl} -q -w net.ipv4.conf.${containerInterface}.accept_local=1 || true
      ${sysctl} -q -w net.ipv4.conf.${containerInterface}.accept_redirects=0 || true
      ${sysctl} -q -w net.ipv4.conf.${containerInterface}.send_redirects=0 || true
    fi

    ${plane} -ready -proxy
    trap - EXIT
    echo "net-box: proxy and IPv4 VPN policy active"
  '';

  watchdogRun = pkgs.writeShellScript "net-box-watchdog-run" ''
    set -eu
    if [ -e "${disableFlag}" ] || ! ${systemctl} is-active --quiet container@net-box.service; then
      exec ${redirectStop}
    fi
    if ${innerCheck}; then
      if ${systemctl} is-active --quiet net-box-redirect.service; then
        exec ${plane} -ready -proxy
      fi
      ${plane} -ready
      ${systemctl} start --no-block net-box-redirect.service
    else
      ${plane}
    fi
  '';

  netboxCli = pkgs.writeShellScriptBin "net-box" ''
    set -euo pipefail
    SYSTEMCTL="${systemctl}"
    NFT="${nft}"
    IP="${ip}"
    CURL="${curl}"
    export NO_PROXY="${cfg.localAddress}" no_proxy="${cfg.localAddress}"
    CONTAINER_UNIT="container@net-box.service"
    REDIRECT_UNIT="net-box-redirect.service"
    WATCHDOG_TIMER="net-box-watchdog.timer"
    URL="http://${cfg.localAddress}:${toString cfg.managementPort}"

    usage() {
      ${pkgs.coreutils}/bin/cat >&2 <<'USAGE'
Usage: net-box <command>

Commands:
  on [--no-container-start]  Remove pause flag, start container (unless flag given) and load host redirect
  off                        Pause internet interception; keep VPN routing and protected destinations
  vpn NAME on|off            Resume or pause one declared VPN
  stop                       Stop the container and keep destination guards (alias off --stop-container)
  status                     Show container/redirect/watchdog state, data-plane health, nft counters & rules
  reload                     Trigger immediate Netlink/VPN rescan and sing-box config reconcile + hot reload
  ui                         Print management UI URL (opens browser in graphical desktop session)

Scope: IPv4 only. IPv6 bypasses these protections.
USAGE
      exit 1
    }

    require_root() {
      if [ "$EUID" -ne 0 ]; then
        echo "netbox: '$1' requires root privileges (please use sudo net-box $1)" >&2
        exit 1
      fi
    }

    state_of() {
      "$SYSTEMCTL" is-active "$1" 2>/dev/null || true
    }

    cmd="''${1:-}"
    if [ $# -gt 0 ]; then shift; fi

    case "$cmd" in
      on)
        require_root on
        ${mkdir} -p /run/net-box
        ${rm} -f "${disableFlag}"

        start_container=1
        if [ "''${1:-}" = "--no-container-start" ]; then start_container=0; fi
        if [ "$start_container" = "1" ] && [ "$(state_of "$CONTAINER_UNIT")" != "active" ]; then
          echo "netbox: starting $CONTAINER_UNIT..."
          if ! "$SYSTEMCTL" start "$CONTAINER_UNIT"; then
            ${redirectStop}
            echo "netbox: ERROR: container failed to start; ordinary IPv4 stays direct; destination guards remain." >&2
            echo "netbox: inspect 'systemctl status $CONTAINER_UNIT' and 'journalctl -u $CONTAINER_UNIT'." >&2
            exit 1
          fi
        fi

        # Clean stop then start avoids SIGTERM-ing an auto-pulled in-flight start job.
        "$SYSTEMCTL" stop "$REDIRECT_UNIT" >/dev/null 2>&1 || true
        if ! "$SYSTEMCTL" start "$REDIRECT_UNIT"; then
          ${redirectStop}
          echo "netbox: ERROR: data plane did not become ready; ordinary IPv4 stays direct; destination guards remain." >&2
          echo "netbox: check 'systemctl status $REDIRECT_UNIT' and container logs (journalctl -M net-box -u sing-box)." >&2
          exit 1
        fi
        echo "netbox transparent proxy: ON (management UI: $URL)"
        ;;

      off|stop)
        require_root off
        ${mkdir} -p /run/net-box
        printf 'disabled by net-box off\n' > "${disableFlag}.tmp.$$"
        ${mv} "${disableFlag}.tmp.$$" "${disableFlag}"

        "$SYSTEMCTL" stop "$REDIRECT_UNIT" >/dev/null 2>&1 || true
        # Explicit synchronous cleanup also covers failed/inactive units.
        ${redirectStop}

        if [ "$cmd" = stop ] || [ "''${1:-}" = "--stop-container" ]; then
          "$SYSTEMCTL" stop "$CONTAINER_UNIT"
          ${plane}
          echo "netbox transparent proxy: OFF (host direct; container stopped)"
        else
          echo "netbox transparent proxy: OFF (host direct restored; container left running)"
        fi
        ;;

      status)
        c_state=$(state_of "$CONTAINER_UNIT")
        r_state=$(state_of "$REDIRECT_UNIT")
        w_state=$(state_of "$WATCHDOG_TIMER")
        if [ -e "${disableFlag}" ]; then
          mode_label="OFF (internet proxy paused, guards retained)"
        elif [ "$r_state" = "active" ]; then
          mode_label="ON (requested; check actual plane below)"
        else
          mode_label="DEGRADED (check destination guards)"
        fi

        echo "mode:       $mode_label"
        echo "container:  $CONTAINER_UNIT = ''${c_state:-unknown} (autoStart=${if cfg.autoStart then "true" else "false"})"
        echo "redirect:   $REDIRECT_UNIT = ''${r_state:-unknown}"
        echo "watchdog:   $WATCHDOG_TIMER = ''${w_state:-unknown} (every ${toString cfg.watchdogIntervalSec}s)"

        printf 'healthz:    '
        if "$CURL" -fsS --max-time 2 "$URL/healthz" 2>/dev/null; then
          echo ""
        else
          echo "unreachable"
        fi

        if [ "$EUID" -eq 0 ]; then
          if ${innerCheck}; then
            echo "inner plane: ready (sing-box listener + netbox-in rules + policy route table)"
          else
            echo "inner plane: NOT ready"
          fi
        fi

        echo ""
        echo "=== net-box policy leases ==="
        if [ "$EUID" -eq 0 ]; then
          ${pkgs.coreutils}/bin/cat /var/lib/net-box-host/leases.json || true
          echo ""
        fi

        echo "=== nftables table inet ${tableName} ==="
        if ! "$NFT" list table inet ${tableName} 2>/dev/null; then
          echo "(absent - fail-open / direct)"
        fi

        echo ""
        echo "=== netboxd summary (VPN / direct CIDRs / forwards) ==="
        if ! "$CURL" -fsS --max-time 3 "$URL/api/v1/summary" 2>/dev/null; then
          echo "(netboxd unreachable)"
          echo ""
        fi
        ;;

      vpn)
        require_root vpn
        [ "$#" -eq 2 ] || usage
        [[ "$1" =~ ^[a-zA-Z0-9_.-]+$ ]] || usage
        case "$2" in on) enabled=true ;; off) enabled=false ;; *) usage ;; esac
        "$CURL" -fsS --max-time 30 -H "X-Net-Box: 1" -H "Content-Type: application/json" \
          --data "{\"name\":\"$1\",\"enabled\":$enabled}" "$URL/api/v1/vpn"
        ;;

      reload)
        echo "netbox: requesting reconcile from $URL/api/v1/reconcile..."
        if "$CURL" -fsS --max-time 50 -H "X-Net-Box: 1" -X POST "$URL/api/v1/reconcile"; then
          echo ""
        else
          echo "netbox: ERROR: reconcile request failed (is netboxd reachable at $URL?)" >&2
          exit 1
        fi
        ;;

      ui)
        echo "$URL"
        if command -v xdg-open >/dev/null 2>&1 && [ -n "''${DISPLAY:-}''${WAYLAND_DISPLAY:-}" ]; then
          xdg-open "$URL" >/dev/null 2>&1 &
        fi
        ;;

      -h|--help|help)
        usage
        ;;

      *)
        usage
        ;;
    esac
  '';
in
{
  # Upstream NixOS ships a DCIM/IPAM application module (services/web-apps/netbox.nix) under
  # `services.netbox` with dataDir `/var/lib/netbox` and units `netbox.service` / `netbox-worker.service`.
  # This module deliberately uses `services.net-box`, default dataDir `/var/lib/net-box`, container
  # `net-box` and `net-box-*` host units so BOTH modules can be enabled side-by-side with no
  # `disabledModules` workaround required.

  options.services.net-box = {
    enable = lib.mkEnableOption "netbox lightweight transparent proxy and mesh networking container";

    hostAddress = lib.mkOption {
      type = lib.types.str;
      default = "10.233.1.1";
      description = "Bare IPv4 address of the host side of the ve-net-box veth pair (must not include a CIDR suffix).";
    };

    localAddress = lib.mkOption {
      type = lib.types.str;
      default = "10.233.1.2";
      description = "Bare IPv4 address of the container side (eth0 inside the netbox container).";
    };

    dataDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/net-box";
      description = "Host directory bind-mounted into the container for persistent config, secrets and VPN state. Never stored in /nix/store.";
    };

    managementPort = lib.mkOption {
      type = lib.types.port;
      default = 9090;
      description = "Port on localAddress where netboxd serves the HTTP API and embedded Web UI.";
    };

    routing = {
      guardPort = lib.mkOption { type = lib.types.port; default = 19553; description = "Loopback socket for the public DNS outage filter."; };
      protectedCIDRs = lib.mkOption { type = lib.types.listOf lib.types.str; default = [ ]; };
      excludeCIDRs = lib.mkOption { type = lib.types.listOf lib.types.str; default = [ ]; };
      priorities = lib.mkOption { type = lib.types.attrsOf (lib.types.listOf lib.types.str); default = { }; };
      probes = lib.mkOption { type = lib.types.attrsOf lib.types.str; default = { }; };
      localDomains = lib.mkOption { type = lib.types.listOf lib.types.str; default = [ ]; };
      localDNS = lib.mkOption { type = lib.types.listOf lib.types.str; default = [ ]; };
    };

    remoteManagement = {
      enable = lib.mkEnableOption "authenticated HTTPS management on a separate IPv4 port";
      port = lib.mkOption { type = lib.types.port; default = 9443; };
      allowed = lib.mkOption { type = lib.types.listOf lib.types.str; default = [ ]; };
      passwordFile = lib.mkOption { type = lib.types.str; default = ""; };
      certFile = lib.mkOption { type = lib.types.str; default = ""; };
      keyFile = lib.mkOption { type = lib.types.str; default = ""; };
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
        tun routes packets entering eth0 into sing-box's TUN interface nb-tun (useful on kernels without CONFIG_NFT_TPROXY).
      '';
    };

    tunAddress = lib.mkOption {
      type = lib.types.str;
      default = "172.31.255.1/30";
      description = "CIDR address assigned to sing-box TUN interface nb-tun in tun mode (kept outside fakeIPRange).";
    };

    interceptDNS = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Hijack host UDP/TCP port 53 egress (except loopback and container addresses) into sing-box before
        applying bypassCIDRs. This lets FakeIP and privateDomains work without modifying /etc/resolv.conf
        even when the host resolver points to a LAN router (e.g. 192.168.1.1). Disable if you rely on
        strict local DNSSEC validation of port 53 to bypassed corporate resolvers.
      '';
    };

    redirectTimeoutSec = lib.mkOption {
      type = lib.types.ints.between 5 600;
      default = 90;
      description = "Maximum seconds net-box-redirect waits for sing-box + inner rules to become ready before failing open.";
    };

    watchdogIntervalSec = lib.mkOption {
      type = lib.types.ints.between 1 60;
      default = 3;
      description = "Interval in seconds between policy watchdog checks on host redirect and container data plane health.";
    };

    autoStart = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Whether container@net-box.service starts automatically at boot.";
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
          example = "/var/lib/net-box/secrets/tailscale-authkey";
          description = "Path inside dataDir containing the auth key. Read at runtime by netboxd/tailscaled, never placed in /nix/store.";
        };
        acceptRoutes = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Pass --accept-routes to tailscale up so subnet routes learned from tailnet are installed (table 52) and picked up by netwatch.";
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
        interfaceName = lib.mkOption {
          type = lib.types.str;
          default = "wg0";
          description = "WireGuard interface name to create inside the container (must match wg* prefix for netwatch).";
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
          example = "/var/lib/net-box/secrets/easytier-secret";
          description = "File inside dataDir containing EasyTier network secret (read at runtime, never written to /nix/store).";
        };
        ipv4 = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          example = "10.144.144.10/24";
          description = "Optional static virtual IPv4 CIDR for EasyTier (passes --ipv4); leave null to use --dhcp=true.";
        };
        devName = lib.mkOption {
          type = lib.types.str;
          default = "et0";
          description = "EasyTier TUN interface name (--dev-name, must start with et and not be eth*).";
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
    assertions = [
      {
        assertion = cfg.routing.localDomains == [ ] || cfg.routing.localDNS != [ ];
        message = "services.net-box.routing.localDomains requires localDNS.";
      }
      {
        assertion = lib.all (name: !(builtins.elem name [ "tailscale" "wireguard" "easytier" ])) (lib.attrNames cfg.vpn.extra);
        message = "VPN names must be unique across built-in and custom adapters.";
      }
      {
        assertion = with cfg.remoteManagement; !enable || (allowed != [ ] && passwordFile != "" && certFile != "" && keyFile != "" && !(builtins.elem port [ cfg.proxyPort cfg.managementPort cfg.dnsPort ]));
        message = "Remote management requires source networks, password and TLS files, and a dedicated port.";
      }
      {
        assertion = cfg.hostAddress != cfg.localAddress;
        message = "services.net-box.hostAddress and services.net-box.localAddress must be different addresses.";
      }
      {
        assertion = cfg.proxyPort != cfg.dnsPort && cfg.proxyPort != cfg.managementPort && cfg.dnsPort != cfg.managementPort;
        message = "services.net-box proxyPort, dnsPort and managementPort must be pairwise distinct.";
      }
    ];

    boot.enableContainers = lib.mkDefault true;
    networking.nftables.enable = lib.mkDefault true;
    networking.nftables.flushRuleset = lib.mkDefault false;

    # Enable forwarding so container egress can be masqueraded, without touching host default route.
    boot.kernel.sysctl."net.ipv4.ip_forward" = lib.mkDefault 1;

    systemd.tmpfiles.rules = [
      "d ${cfg.dataDir} 0700 root root -"
      "d ${cfg.dataDir}/sing-box 0750 root root -"
      "d ${cfg.dataDir}/wireguard 0700 root root -"
      "d /run/net-box 0755 root root -"
    ];

    # Defense in depth: NixOS containers module already adds NM_UNMANAGED=1 for v[eb]-*.
    services.udev.extraRules = ''
      # netbox: never hand container veth interfaces to NetworkManager
      SUBSYSTEM=="net", KERNEL=="${containerInterface}", ENV{NM_UNMANAGED}="1"
    '';

    # Allow only reverseForwards target ports from container to host on ve-net-box (when firewall enabled).
    networking.firewall.interfaces.${containerInterface} = {
      allowedTCPPorts = reverseTCPPorts;
      allowedUDPPorts = reverseUDPPorts;
    };

    # Allow container-initiated reverse-forward connections to hostAddress on ANY port (including
    # API-added runtime forwards). Scoped strictly to the point-to-point veth and hostAddress, so
    # host LAN/WAN IPs are not exposed.
    networking.firewall.extraInputRules = ''
      iifname "${containerInterface}" ip daddr ${cfg.hostAddress} accept comment "netbox container reverse forwards to hostAddress"
    '';

    # When users enable networking.firewall.filterForward (policy drop on forward), explicitly allow
    # container outbound traffic through ve-net-box (replies are covered by ct established/related accept).
    networking.firewall.extraForwardRules = ''
      iifname "${containerInterface}" oifname != "${containerInterface}" accept comment "netbox container egress"
    '';

    # NixOS firewall checkReversePath (default true) creates an nftables `chain rpfilter` with policy drop
    # that is INDEPENDENT of sysctl rp_filter. sing-box tproxy/tun replies to host-originated flows carry
    # the original target public IP as source but arrive physically on ve-net-box, so FIB expects them on
    # the WAN interface and would drop them. ve-net-box is a dedicated point-to-point veth to our container,
    # so allowing iifname ve-net-box in rpfilter-allow is safe and does not weaken WAN/LAN rpfilter checks.
    networking.firewall.extraReversePathFilterRules = ''
      iifname "${containerInterface}" accept comment "netbox container veth return path"
    '';

    containers.net-box = {
      autoStart = cfg.autoStart;
      privateNetwork = true;
      privateUsers = "no";
      enableTun = true;
      hostAddress = cfg.hostAddress;
      localAddress = cfg.localAddress;
      additionalCapabilities = [ "CAP_NET_ADMIN" "CAP_NET_RAW" "CAP_NET_BIND_SERVICE" ];

      bindMounts.${cfg.dataDir} = {
        hostPath = cfg.dataDir;
        mountPoint = cfg.dataDir;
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
        imports = [
          ./container.nix
          # Materialize enabled declarative vpn.extra daemons as systemd services inside the container.
          # netboxd's genericAdapter only monitors their interfaces and contributes staticCIDRs/domains.
          ({ lib, ... }: {
            systemd.services = lib.mapAttrs'
              (name: v: lib.nameValuePair "net-box-vpn-${name}" (lib.mkMerge [
                v.unit
                {
                  description = lib.mkDefault "netbox custom VPN (${name})";
                  after = lib.mkDefault [ "network.target" ];
                  wantedBy = lib.mkDefault [ "multi-user.target" ];
                }
              ]))
              (lib.filterAttrs (_: v: v.enable && v.unit != { }) cfg.vpn.extra);
          })
        ];
      };
    };

    # Only socket-activated during DNS outages. The filter has no access
    # to VPN state or privileges to change host routing.
    users.groups.net-box-guard = { };
    users.users.net-box-guard = {
      isSystemUser = true;
      group = "net-box-guard";
    };
    systemd.sockets.net-box-dns-guard = lib.mkIf cfg.interceptDNS {
      wantedBy = [ "sockets.target" ];
      before = [ "net-box-guard.service" ];
      socketConfig = {
        ListenStream = "127.0.0.1:${toString cfg.routing.guardPort}";
        ListenDatagram = "127.0.0.1:${toString cfg.routing.guardPort}";
      };
    };
    systemd.services.net-box-dns-guard = lib.mkIf cfg.interceptDNS {
      requires = [ "net-box-dns-guard.socket" ];
      serviceConfig = {
        ExecStart = "${plane} -dns-guard";
        User = "net-box-guard";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        MemoryMax = "96M";
        Restart = "on-failure";
      };
    };
    # Keep protection independent of the container and proxy lifetimes.
    systemd.services.net-box-guard = {
      wantedBy = [ "multi-user.target" ];
      before = [ "container@net-box.service" "net-box-redirect.service" "net-box-watchdog.service" ];
      after = [ "nftables.service" ] ++ lib.optional cfg.interceptDNS "net-box-dns-guard.socket";
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = plane;
        ExecStop = "${plane} -clear";
      };
    };

    # Lifecycle-bound host redirect:
    # - bound to container@net-box.service via BindsTo (stop/crash of container stops this unit -> ExecStopPost cleanup)
    # - ConditionPathExists gates `net-box off` flag so watchdog won't fight manual off
    # - ExecStart gates rule installation on actual inner sing-box + netbox-in readiness
    systemd.services.net-box-redirect = {
      description = "netbox host transparent redirect rules (bound to netbox container)";
      after = [ "container@net-box.service" "network.target" "net-box-guard.service" ];
      requires = [ "container@net-box.service" ];
      bindsTo = [ "container@net-box.service" ];
      partOf = [ "container@net-box.service" ];
      wantedBy = [ "container@net-box.service" ];

      unitConfig = {
        ConditionPathExists = "!${disableFlag}";
        StartLimitIntervalSec = 0;
      };

      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${redirectStart}";
        ExecStopPost = [ "${redirectStop}" ];
        TimeoutStartSec = "${toString (cfg.redirectTimeoutSec + 15)}s";
        TimeoutStopSec = "20s";
      };
    };

    systemd.services.net-box-watchdog = {
      description = "netbox host redirect policy watchdog";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${watchdogRun}";
        TimeoutStartSec = 30;
      };
    };

    systemd.timers.net-box-watchdog = {
      description = "netbox policy watchdog timer";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "5s";
        OnUnitActiveSec = "${toString cfg.watchdogIntervalSec}s";
        AccuracySec = "500ms";
        RandomizedDelaySec = "0";
        Unit = "net-box-watchdog.service";
      };
    };

    environment.systemPackages = [ netboxCli netboxdPkg ];
  };
}
