{ pkgs, mode, soak ? false }:
let
  duration = if soak then 7200 else 60;
  # The peer keys are created at boot by the guest, never by the Nix build.
  tunnel = id: {
    interfacePrefixes = [ "wg${id}" ];
    staticCIDRs = [ "10.42.0.0/24" ] ++ pkgs.lib.optional (id == "1") "10.43.0.1/32";
    unit = {
      path = [ pkgs.iproute2 pkgs.wireguard-tools ];
      serviceConfig = { Type = "oneshot"; RemainAfterExit = true; };
      script = ''
        cd /var/lib/net-box/wireguard
        ip link add wg${id} type wireguard
        wg set wg${id} private-key client${id} peer "$(cat peer${id}.pub)" \
          endpoint 10.233.1.1:5182${id} allowed-ips 10.42.0.0/24${pkgs.lib.optionalString (id == "1") ",10.43.0.1/32"}
        ip addr add 10.98.${id}.2/24 dev wg${id}
        ip link set wg${id} up
      '';
      preStop = "ip link del wg${id}";
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "net-box-${mode}${pkgs.lib.optionalString soak "-soak"}";
  globalTimeout = duration + 1500;
  nodes.machine = { config, lib, ... }: {
    imports = [ ../modules/default.nix ];
    virtualisation.memorySize = 2560;
    # Both closures are built offline, including the real container module.
    system.switch.enable = true;
    nix.enable = true;
    virtualisation.additionalPaths = [ config.system.build.toplevel ];
    specialisation.upgrade.configuration = {
      environment.etc."net-box-ci-upgraded".text = "generation-b";
      services.net-box.reverseForwards = [
        { protocol = "tcp"; listenPort = 18082; hostPort = 18081; }
      ];
    };
    environment.etc."net-box-ci-guest".text = mode;
    boot.kernelModules = [ "tun" "nft_tproxy" "wireguard" ];
    networking.firewall.enable = lib.mkForce true;
    networking.firewall.filterForward = true;
    services.net-box = {
      enable = true;
      autoStart = false;
      transparentMode = mode;
      privateDomains = [ ".corp.test" ];
      privateDNSServers = [ "10.42.0.1" ];
      upstreamDNS = [ "203.0.113.10" ];
      reverseForwards = [
        { protocol = "tcp"; listenPort = 18080; hostPort = 18081; }
      ];
      routing = {
        protectedCIDRs = [ "203.0.113.11/32" "203.0.113.14/32" ];
        priorities."10.43.0.1/32" = [ "primary" ];
        priorities."10.42.0.0/24" = [ "primary" "backup" ];
        probes = {
          "primary@10.43.0.1/32" = "10.43.0.1:8080";
          primary = "10.42.0.1:8080";
          backup = "10.42.0.1:8080";
        };
      };
      vpn.extra = { primary = tunnel "1"; backup = tunnel "2"; };
    };
    environment.systemPackages = with pkgs; [
      curl jq iproute2 nftables python3 wireguard-tools dnsutils
    ];
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    try:
        print(machine.succeed(
            "bash ${./integration.sh} ${./peer.py} ${./resilience.sh} ${toString duration}",
            timeout=${toString (duration + 1100)},
        ))
        machine.copy_from_vm("/tmp/resilience.log")
    except Exception:
        for command in [
            "tail -60 /tmp/resilience.log; readlink -f /run/current-system",
            "net-box status; cat /tmp/relay.log; ip netns exec peer nft list ruleset",
            "ip -4 rule; ip -4 route; ip -n peer addr",
            "journalctl -b -u 'net-box-*' -u container@net-box --no-pager -n 80",
            "journalctl -M net-box -b --no-pager -n 120",
            "nixos-container run net-box -- ip -4 rule",
            "nixos-container run net-box -- nft list ruleset",
        ]:
            print(machine.execute(command, timeout=15))
        raise
  '';
}
