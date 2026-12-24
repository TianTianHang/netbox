{ config, pkgs, lib, netboxSettings ? { }, netboxdPackage ? null, ... }:
let
  ns = {
    hostAddress = netboxSettings.hostAddress or "10.233.1.1";
    localAddress = netboxSettings.localAddress or "10.233.1.2";
    dataDir = netboxSettings.dataDir or "/var/lib/netbox";
    managementPort = netboxSettings.managementPort or 9090;
    proxyPort = netboxSettings.proxyPort or 7895;
    dnsPort = netboxSettings.dnsPort or 53;
    fakeIPRange = netboxSettings.fakeIPRange or "198.18.0.0/15";
    transparentMode = netboxSettings.transparentMode or "tproxy";
    upstreamDNS = netboxSettings.upstreamDNS or [ "223.5.5.5" ];
    privateDomains = netboxSettings.privateDomains or [ ".ts.net" ];
    privateDNSServers = netboxSettings.privateDNSServers or [ "100.100.100.100" ];
  };

  singBoxDir = "${ns.dataDir}/sing-box";
  singBoxConfig = "${singBoxDir}/config.json";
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

  # Stage 1 safe bootstrap template (no secrets; only written if config.json does not exist yet).
  # netboxd (Stage 3) owns ongoing rendering, validation and reload to this exact path.
  bootstrapConfig = {
    log = {
      level = "info";
      timestamp = true;
    };
    dns = {
      servers =
        (lib.imap1 (i: ip: { tag = "bootstrap-dns-${toString i}"; type = "udp"; server = ip; }) ns.upstreamDNS)
        ++ [
          { tag = "fakeip"; type = "fakeip"; inet4_range = ns.fakeIPRange; }
        ]
        ++ (lib.imap1 (i: ip: { tag = "private-dns-${toString i}"; type = "udp"; server = ip; }) ns.privateDNSServers);
      rules =
        (map (d: { domain_suffix = [ d ]; server = "private-dns-1"; }) ns.privateDomains)
        ++ [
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
    ];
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
      auto_detect_interface = true;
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
  '';
in
{
  # Container DNS and networking: keep eth0 address/default route from container-init intact.
  # Point container-local lookups at sing-box's local hijack listener; upstream DNS uses bare IPs to avoid loops.
  networking.useHostResolvConf = lib.mkForce false;
  networking.nameservers = lib.mkForce [ "127.0.0.1" ];
  networking.networkmanager.enable = lib.mkForce false;
  networking.useDHCP = lib.mkForce false;
  networking.useNetworkd = lib.mkForce false;
  systemd.network.enable = lib.mkForce false;

  networking.nftables.enable = true;
  networking.firewall.enable = false;

  boot.kernel.sysctl = {
    "net.ipv4.ip_forward" = 1;
    "net.ipv4.conf.all.rp_filter" = 0;
    "net.ipv4.conf.default.rp_filter" = 0;
  };

  # Keep services.sing-box for user/group/CAP setup, but render & run exclusively from dataDir.
  services.sing-box = {
    enable = true;
    settings = lib.mkForce { };
  };

  systemd.services.sing-box = {
    after = [ "network.target" ];
    serviceConfig = {
      WorkingDirectory = lib.mkForce "/";
      ExecStartPre = lib.mkForce [ "+${singBoxBootstrap}" ];
      ExecStart = lib.mkForce [
        ""
        "${lib.getExe config.services.sing-box.package} -D ${singBoxDir} run -c ${singBoxConfig}"
      ];
      ExecReload = lib.mkForce [ "${pkgs.procps}/bin/kill -HUP $MAINPID" ];
    };
  };

  systemd.tmpfiles.rules = [
    "d ${ns.dataDir} 0700 root root -"
    "d ${singBoxDir} 0750 sing-box sing-box -"
  ];

  environment.systemPackages = [
    pkgs.sing-box
    pkgs.tailscale
    pkgs.wireguard-tools
    pkgs.nftables
    pkgs.iproute2
  ];

  systemd.services.netboxd = {
    description = "netbox management daemon (sing-box renderer, VPN adapters, Web UI)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" ];
    serviceConfig = {
      Type = "simple";
      User = "root";
      Group = "root";
      ExecStart = "${netboxdPkg}/bin/netboxd -listen 0.0.0.0:${toString ns.managementPort} -data-dir ${ns.dataDir} -proxy-port ${toString ns.proxyPort}";
      Restart = "always";
      RestartSec = 2;
    };
  };

  system.stateVersion = lib.mkDefault "25.11";
}
