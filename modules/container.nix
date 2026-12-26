{ config, pkgs, lib, netboxSettings ? { }, netboxdPackage ? null, ... }:

let
  ns = {
    hostAddress = netboxSettings.hostAddress or "10.233.1.1";
    localAddress = netboxSettings.localAddress or "10.233.1.2";
    dataDir = netboxSettings.dataDir or "/var/lib/net-box";
    managementPort = netboxSettings.managementPort or 9090;
    proxyPort = netboxSettings.proxyPort or 7895;
    dnsPort = netboxSettings.dnsPort or 53;
    fakeIPRange = netboxSettings.fakeIPRange or "198.18.0.0/15";
    transparentMode = netboxSettings.transparentMode or "tproxy";
    tunAddress = netboxSettings.tunAddress or "172.31.255.1/30";
    upstreamDNS = netboxSettings.upstreamDNS or [ "223.5.5.5" ];
    privateDomains = netboxSettings.privateDomains or [ ".ts.net" ];
    privateDNSServers = netboxSettings.privateDNSServers or [ "100.100.100.100" ];
    interceptDNS = netboxSettings.interceptDNS or true;
    bypassCIDRs = netboxSettings.bypassCIDRs or [ ];
    extraProxiedCIDRs = netboxSettings.extraProxiedCIDRs or [ ];
    reverseForwards = netboxSettings.reverseForwards or [ ];
    vpn = netboxSettings.vpn or { };
  };

  singBoxPkg = config.services.sing-box.package;
  singBoxDir = "${ns.dataDir}/sing-box";
  singBoxConfig = "${singBoxDir}/config.json";

  netboxdPkg =
    if netboxdPackage != null then netboxdPackage
    else import ./package.nix { inherit pkgs; };

  strOrEmpty = v: if v == null then "" else v;
  tsVPN = ns.vpn.tailscale or { };
  wgVPN = ns.vpn.wireguard or { };
  etVPN = ns.vpn.easytier or { };
  extraVPN = ns.vpn.extra or { };

  # Runtime JSON settings consumed by netboxd (must match internal/config/config.go json tags).
  # Contains NO secret values — only file paths inside dataDir where secrets live on the host bind mount.
  netboxdJSON = pkgs.writeText "netboxd.json" (builtins.toJSON {
    host_address = ns.hostAddress;
    local_address = ns.localAddress;
    data_dir = ns.dataDir;
    routing = (netboxSettings.routing or { }) // { enabled = true; };
    remote = netboxSettings.remoteManagement or { };
    management_port = ns.managementPort;
    proxy_port = ns.proxyPort;
    dns_port = ns.dnsPort;
    fakeip_range = ns.fakeIPRange;
    transparent_mode = ns.transparentMode;
    tun_address = ns.tunAddress;

    intercept_dns = ns.interceptDNS;
    bypass_cidrs = ns.bypassCIDRs;
    extra_proxied_cidrs = ns.extraProxiedCIDRs;
    private_domains = ns.privateDomains;
    private_dns_servers = ns.privateDNSServers;
    upstream_dns = ns.upstreamDNS;

    reverse_forwards = map (r: {
      protocol = r.protocol;
      listen_port = r.listenPort;
      host_port = r.hostPort;
    }) ns.reverseForwards;

    vpn = {
      tailscale = {
        enable = tsVPN.enable or false;
        login_server = strOrEmpty (tsVPN.loginServer or null);
        auth_key_file = strOrEmpty (tsVPN.authKeyFile or null);
        accept_routes = tsVPN.acceptRoutes or true;
        extra_args = tsVPN.extraArgs or [ ];
      };
      wireguard = {
        enable = wgVPN.enable or false;
        config_file = wgVPN.configFile or "${ns.dataDir}/wireguard/wg0.conf";
        use_userspace = wgVPN.useUserspace or false;
        interface_name = wgVPN.interfaceName or "wg0";
      };
      easytier = {
        enable = etVPN.enable or false;
        servers = etVPN.servers or [ ];
        network_name = strOrEmpty (etVPN.networkName or null);
        network_secret_file = strOrEmpty (etVPN.networkSecretFile or null);
        ipv4 = strOrEmpty (etVPN.ipv4 or null);
        dev_name = etVPN.devName or "et0";
        extra_args = etVPN.extraArgs or [ ];
      };
      extra = lib.mapAttrs (_: v: {
        managed = v.managed or false;
        enable = v.enable or true;
        interface_prefixes = v.interfacePrefixes or [ ];
        static_cidrs = v.staticCIDRs or [ ];
        private_domains = v.privateDomains or [ ];
      }) extraVPN;
    };

    run_dir = "/run/net-box";
    sing_box_bin = "${lib.getExe singBoxPkg}";
    sing_box_dir = singBoxDir;
    sing_box_config = singBoxConfig;
    tailscaled_bin = "${pkgs.tailscale}/bin/tailscaled";
    tailscale_bin = "${pkgs.tailscale}/bin/tailscale";
    wg_bin = "${pkgs.wireguard-tools}/bin/wg";
    wireguard_go_bin = "${lib.getExe pkgs.wireguard-go}";
    easytier_bin = "${pkgs.easytier}/bin/easytier-core";
    ip_bin = "${pkgs.iproute2}/bin/ip";
    nft_bin = "${pkgs.nftables}/bin/nft";
    systemctl_bin = "${pkgs.systemd}/bin/systemctl";
  });

  isTproxy = ns.transparentMode == "tproxy";
  innerMark = if isTproxy then 804 else 805;
  innerTableNum = if isTproxy then 804 else 805;
  # Anti-leak safety net: while table 805 is momentarily empty during sing-box SIGHUP TUN
  # recreation, packets marked fwmark 805 hit this blackhole rule instead of falling through
  # to the main routing table (which would silently bypass sing-box and leak direct).
  innerBlackholePrio = innerTableNum + 1;

  ip = "${pkgs.iproute2}/bin/ip";
  ss = "${pkgs.iproute2}/bin/ss";
  nft = "${pkgs.nftables}/bin/nft";
  sysctl = "${pkgs.procps}/bin/sysctl";
  systemctl = "${pkgs.systemd}/bin/systemctl";
  grep = "${pkgs.gnugrep}/bin/grep";
  awk = "${pkgs.gawk}/bin/awk";
  date = "${pkgs.coreutils}/bin/date";
  sleep = "${pkgs.coreutils}/bin/sleep";

  nftRules = import ./nft-rules.nix { inherit lib; };
  innerNftFile = pkgs.writeText "netbox-inner-table.nft" (nftRules.mkInnerTable {
    inherit (ns) transparentMode hostAddress localAddress proxyPort;
    innerInterface = "eth0";
  });

  # DNS architecture:
  # - Queries arriving from container-local processes (inbound dns-in, i.e. /etc/resolv.conf -> 127.0.0.1)
  #   get REAL upstream answers (except privateDomains which go to privateDNSServers). This prevents local
  #   daemons like tailscaled from receiving FakeIP addresses they cannot map back to domains.
  # - DNS hijacked from host traffic (tproxy-in / tun-in, any port 53 packet) hits query_type rule -> FakeIP
  #   (except privateDomains which match first and always return real private DNS answers).
  # - Private domain rules MUST precede the fakeip query_type rule.
  privateServers =
    lib.imap1 (i: ipAddr: { tag = "private-dns-${toString i}"; type = "udp"; server = ipAddr; }) ns.privateDNSServers;

  privateRules = lib.optionals (ns.privateDomains != [ ] && ns.privateDNSServers != [ ]) [
    { domain_suffix = ns.privateDomains; server = "private-dns-1"; }
  ];

  tunInbounds = lib.optionals (!isTproxy) [
    {
      type = "tun";
      tag = "tun-in";
      interface_name = "nb-tun";
      address = [ ns.tunAddress ];
      mtu = 1500;
      auto_route = false;
      strict_route = false;
    }
  ];

  # sing-box 1.12 schema (verified with sing-box 1.12.25 `sing-box check`):
  # - no legacy type:"dns" inbound; direct inbound on port 53 + hijack-dns route action
  # - route.default_domain_resolver required to avoid 1.12 deprecation warning
  # - auto_detect_interface = false on purpose: loop prevention is structural (only eth0 PREROUTING
  #   is intercepted, never sing-box's locally generated OUTPUT). Leaving interface unbound lets
  #   kernel route mesh CIDRs via tailscale0 / wg* / et* (including Tailscale's policy routing table 52).
  bootstrapConfig = {
    log = {
      level = "info";
      timestamp = true;
    };
    dns = {
      servers =
        (lib.imap1 (i: ipAddr: { tag = "bootstrap-dns-${toString i}"; type = "udp"; server = ipAddr; }) ns.upstreamDNS)
        ++ [
          { tag = "fakeip"; type = "fakeip"; inet4_range = ns.fakeIPRange; }
        ]
        ++ privateServers;
      rules = privateRules ++ [
        { inbound = [ "dns-in" ]; server = "bootstrap-dns-1"; }
        { query_type = [ "A" "AAAA" ]; server = "fakeip"; rewrite_ttl = 1; }
      ];
      independent_cache = true;
    };
    inbounds = [
      {
        type = "tproxy";
        tag = "tproxy-in";
        listen = "0.0.0.0";
        listen_port = ns.proxyPort;
      }
      {
        type = "direct";
        tag = "dns-in";
        listen = "0.0.0.0";
        listen_port = ns.dnsPort;
      }
    ] ++ tunInbounds;
    outbounds = [
      { type = "direct"; tag = "direct"; }
    ];
    route = {
      default_domain_resolver = "bootstrap-dns-1";
      rules = [
        { inbound = [ "dns-in" ]; action = "hijack-dns"; }
        { port = 53; action = "hijack-dns"; }
      ];
      final = "direct";
      auto_detect_interface = false;
    };
  };

  bootstrapJSON = pkgs.writeText "netbox-sing-box-bootstrap.json" (builtins.toJSON bootstrapConfig);

  singBoxBootstrap = pkgs.writeShellScript "netbox-sing-box-bootstrap" ''
    set -eu
    mkdir -p ${singBoxDir}
    chown sing-box:sing-box ${singBoxDir}
    chmod 0750 ${singBoxDir}
    if [ ! -s ${singBoxConfig} ]; then
      install -m 0600 -o sing-box -g sing-box ${bootstrapJSON} ${singBoxConfig}
    fi
    chown sing-box:sing-box ${singBoxConfig}
    chmod 0600 ${singBoxConfig}
    ${singBoxPkg}/bin/sing-box check -c ${singBoxConfig}
  '';

  # Inner fail-open teardown: removes container interception rules and policy routing tables.
  # sing-box's nb-tun device itself is owned by sing-box and intentionally NOT deleted here.
  netboxNetStop = pkgs.writeShellScript "net-box-net-stop" ''
    set -u
    [ -f /run/net-box/proxy-owned ] || exit 0
    ${nft} list table inet netbox-in 2>/dev/null | ${grep} -q 'comment "net-box:proxy"' && ${nft} delete table inet netbox-in
    ${ip} -4 rule del priority ${toString innerTableNum} fwmark ${toString innerMark} table ${toString innerTableNum} protocol 197 2>/dev/null || true
    ${ip} -4 rule del priority ${toString innerBlackholePrio} fwmark ${toString innerMark} blackhole protocol 197 2>/dev/null || true
    ${ip} -4 route del ${if isTproxy then "local 0.0.0.0/0 dev lo" else "default dev nb-tun"} table ${toString innerTableNum} proto 197 2>/dev/null || true
    ${pkgs.coreutils}/bin/rm -f /run/net-box/proxy-owned
    exit 0
  '';

  # Waits for sing-box listeners (and nb-tun in tun mode) before installing inner redirect rules.
  # Bound to sing-box.service via net-box-net.service BindsTo: if sing-box stops or crashes, systemd
  # stops net-box-net and ExecStopPost restores inner fail-open immediately.
  netboxNetStart = pkgs.writeShellScript "net-box-net-start" ''
    set -eu
    ${netboxNetStop}

    if ${nft} list table inet netbox-in >/dev/null 2>&1 || \
       ${ip} -4 rule show | ${grep} -Eq '^(${toString innerTableNum}|${toString innerBlackholePrio}):|lookup ${toString innerTableNum}( |$)' || \
       [ -n "$(${ip} -4 route show table ${toString innerTableNum} 2>/dev/null || true)" ]; then
      echo "proxy policy resource conflict" >&2
      exit 1
    fi
    ${pkgs.coreutils}/bin/mkdir -p /run/net-box
    ${pkgs.coreutils}/bin/touch /run/net-box/proxy-owned
    trap '${netboxNetStop}' EXIT

    deadline=$(( $(${date} +%s) + 30 ))
    echo "net-box-net: waiting for sing-box proxy listener on :${toString ns.proxyPort} (mode=${ns.transparentMode})..."

    while true; do
      sstate=$(${systemctl} is-active sing-box.service 2>/dev/null || true)
      if [ "$sstate" != "active" ] && [ "$sstate" != "activating" ]; then
        echo "net-box-net: sing-box.service state=$sstate; aborting (fail-open)" >&2
        exit 1
      fi

      tcp_ready=0
      if ${ss} -H -ltn 2>/dev/null | ${awk} -v p=":${toString ns.proxyPort}" '$4 ~ p"$" { f=1 } END { exit !f }'; then
        tcp_ready=1
      fi

      tun_ready=1
      if [ "${if isTproxy then "0" else "1"}" = "1" ]; then
        if ${ip} link show dev nb-tun >/dev/null 2>&1; then
          ${ip} link set dev nb-tun up || true
          tun_ready=1
        else
          tun_ready=0
        fi
      fi

      if [ "$tcp_ready" = "1" ] && [ "$tun_ready" = "1" ]; then
        break
      fi

      if [ "$(${date} +%s)" -ge "$deadline" ]; then
        echo "net-box-net: sing-box data plane not ready within 30s; failing open" >&2
        exit 1
      fi
      ${sleep} 0.5
    done

    # Network namespace sysctls (container netns only; never affect host netns).
    ${sysctl} -q -w net.ipv4.ip_forward=1 || true
    ${sysctl} -q -w net.ipv4.conf.all.rp_filter=0 || true
    ${sysctl} -q -w net.ipv4.conf.default.rp_filter=0 || true
    ${sysctl} -q -w net.ipv4.conf.eth0.rp_filter=0 || true
    ${sysctl} -q -w net.ipv4.conf.lo.rp_filter=0 || true
    ${sysctl} -q -w net.ipv4.conf.lo.accept_local=1 || true
    ${sysctl} -q -w net.ipv4.conf.all.send_redirects=0 || true
    ${sysctl} -q -w net.ipv4.conf.eth0.send_redirects=0 || true
    ${sysctl} -q -w net.ipv4.conf.eth0.accept_redirects=0 || true

    if [ "${if isTproxy then "1" else "0"}" = "1" ]; then
      # TPROXY requires local delivery via lo for original destination addresses.
      ${ip} route add local 0.0.0.0/0 dev lo table ${toString innerTableNum} proto 197
    else
      # TUN receives packets routed into nb-tun via table 805.
      ${ip} route add default dev nb-tun table ${toString innerTableNum} proto 197
    fi

    ${ip} rule add priority ${toString innerTableNum} fwmark ${toString innerMark} table ${toString innerTableNum} protocol 197
    ${ip} rule show | ${grep} -q '^${toString innerTableNum}:' || { echo "net-box-net: failed to install ip rule ${toString innerTableNum}" >&2; exit 1; }

    # Blackhole rule right below the lookup rule: only triggers when table ${toString innerTableNum}
    # has no matching route (e.g. nb-tun briefly recreated on SIGHUP). Never matches healthy traffic.
    ${ip} rule add priority ${toString innerBlackholePrio} fwmark ${toString innerMark} blackhole protocol 197
    ${ip} rule show | ${grep} -q '^${toString innerBlackholePrio}:.*blackhole' || { echo "net-box-net: failed to install anti-leak blackhole rule ${toString innerBlackholePrio}" >&2; exit 1; }

    ${nft} -f ${innerNftFile}
    ${nft} list table inet netbox-in >/dev/null

    trap - EXIT
    echo "net-box-net: inner ${ns.transparentMode} interception ACTIVE (table inet netbox-in, fwmark ${toString innerMark}, table ${toString innerTableNum})"
  '';
in
{
  # Container DNS and networking: keep eth0 address/default route from container-init intact.
  # Point container-local lookups at sing-box's local dns-in (real answers for local processes).
  networking.useHostResolvConf = lib.mkForce false;
  networking.nameservers = lib.mkForce [ "127.0.0.1" ];
  networking.networkmanager.enable = lib.mkForce false;
  networking.useDHCP = lib.mkForce false;
  networking.useNetworkd = lib.mkForce false;
  systemd.network.enable = lib.mkForce false;

  networking.nftables.enable = true;
  networking.nftables.flushRuleset = lib.mkForce false;
  networking.firewall.enable = false;
  networking.nftables.tables.netbox_mgmt = {
    family = "inet";
    content = ''
      # OUTPUT can still see eth0 before a policy mark changes the egress.
      # Check the final device even when the dynamic L3 table is absent.
      chain guard_private_dns {
        type filter hook postrouting priority filter; policy accept;
        ${lib.optionalString (ns.privateDNSServers != [ ]) "oifname \"eth0\" ip daddr { ${lib.concatStringsSep ", " ns.privateDNSServers} } meta l4proto { tcp, udp } th dport 53 drop"}
      }
      chain input {
        type filter hook input priority filter; policy accept;
        ip daddr ${ns.localAddress} tcp dport ${toString ns.managementPort} iifname != "eth0" drop
        ip daddr ${ns.localAddress} tcp dport ${toString ns.managementPort} ip saddr != ${ns.hostAddress} drop
      }
    '';
  };

  boot.kernel.sysctl = {
    "net.ipv4.ip_forward" = 1;
    "net.ipv4.conf.all.rp_filter" = 0;
    "net.ipv4.conf.default.rp_filter" = 0;
    "net.ipv4.conf.eth0.rp_filter" = 0;
  };

  # Keep services.sing-box for user/group/CAP setup, but render & run exclusively from dataDir.
  services.sing-box = {
    enable = true;
    settings = lib.mkForce { };
  };

  systemd.services.sing-box = {
    after = [ "network.target" ];
    # Keep net-box-net.service active for as long as sing-box is active (restarts it if needed),
    # while net-box-net's BindsTo ensures net-box-net stops (and cleans rules) whenever sing-box stops.
    upholds = [ "net-box-net.service" ];
    unitConfig = {
      StartLimitIntervalSec = 0;
    };
    serviceConfig = {
      WorkingDirectory = lib.mkForce "/";
      Restart = lib.mkForce "on-failure";
      RestartSec = lib.mkForce "2s";
      ExecStartPre = lib.mkForce [ "+${singBoxBootstrap}" ];
      ExecStart = lib.mkForce [
        ""
        "${lib.getExe singBoxPkg} -D ${singBoxDir} run -c ${singBoxConfig}"
      ];
      ExecReload = lib.mkForce [ "${pkgs.procps}/bin/kill -HUP $MAINPID" ];
    };
  };

  systemd.services.net-box-net = {
    description = "netbox container transparent interception (bound to sing-box lifecycle)";
    wantedBy = [ "multi-user.target" "sing-box.service" ];
    after = [ "sing-box.service" "network.target" ];
    requires = [ "sing-box.service" ];
    bindsTo = [ "sing-box.service" ];
    partOf = [ "sing-box.service" ];

    unitConfig = {
      StartLimitIntervalSec = 0;
    };

    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${netboxNetStart}";
      ExecStopPost = [ "${netboxNetStop}" ];
      TimeoutStartSec = "40s";
      TimeoutStopSec = "15s";
    };
  };

  systemd.tmpfiles.rules = [
    "d ${ns.dataDir} 0700 root root -"
    "d ${singBoxDir} 0750 sing-box sing-box -"
    "d ${ns.dataDir}/wireguard 0700 root root -"
    "d ${ns.dataDir}/tailscale 0700 root root -"
    "d ${ns.dataDir}/secrets 0700 root root -"
    "d /run/net-box 0755 root root -"
  ];

  environment.etc."net-box/bootstrap-sing-box.json".source = bootstrapJSON;
  environment.etc."net-box/netboxd.json".source = netboxdJSON;

  environment.systemPackages = [
    singBoxPkg
    pkgs.tailscale
    pkgs.wireguard-tools
    pkgs.wireguard-go
    pkgs.easytier
    pkgs.nftables
    pkgs.iproute2
    pkgs.curl
  ];

  systemd.services.netboxd = {
    description = "netbox management daemon (sing-box renderer, VPN adapters, Web UI)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" "sing-box.service" ];
    wants = [ "sing-box.service" ];
    serviceConfig = {
      Type = "simple";
      User = "root";
      Group = "root";
      Environment = [ "PATH=/run/current-system/sw/bin:/run/current-system/sw/sbin" ];
      # Default KillMode=control-group ensures leftover VPN child daemons are cleaned on stop/crash.
      ExecStart = "${netboxdPkg}/bin/netboxd -config /etc/net-box/netboxd.json -listen ${ns.localAddress}:${toString ns.managementPort}";
      Restart = "always";
      RestartSec = 2;
      TimeoutStopSec = 20;
    };
  };

  system.stateVersion = lib.mkDefault "25.11";
}
