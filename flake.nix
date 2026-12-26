{
  description = "netbox: NixOS lightweight transparent proxy and multi mesh-VPN integration container";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;

      mkNetboxd = pkgs: import ./modules/package.nix { inherit pkgs; };
    in
    {
      packages = forAllSystems (system:
        let pkgs = nixpkgs.legacyPackages.${system};
            vm = mode: soak: import ./tests/vm.nix { inherit pkgs mode soak; };
        in {
          vm-tproxy = vm "tproxy" false;
          vm-tun = vm "tun" false;
          soak-tproxy = vm "tproxy" true;
          soak-tun = vm "tun" true;
          netboxd = mkNetboxd pkgs;
          default = self.packages.${system}.netboxd;
        });

      nixosModules = {
        default = ./modules/default.nix;
        net-box = ./modules/default.nix;
        netbox = ./modules/default.nix;
      };

      devShells = forAllSystems (system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in {
          browser = pkgs.mkShell {
            packages = [
              pkgs.go
              pkgs.chromium
              (pkgs.python3.withPackages (p: [ p.playwright ]))
            ];
            FONTCONFIG_FILE = pkgs.makeFontsConf {
              fontDirectories = [ pkgs.dejavu_fonts pkgs.noto-fonts-cjk-sans ];
            };
          };
          default = pkgs.mkShell {
            packages = with pkgs; [
              go
              nftables
              iproute2
            ];
          };
        });

      checks = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          lib = pkgs.lib;
          buildPkgs = pkgs.buildPackages;

          nftRules = import ./modules/nft-rules.nix { inherit lib; };

          hostFixture = name: settings:
            let configFile = pkgs.writeText "host-fixture.json" (builtins.toJSON settings);
            in pkgs.runCommand name { } ''
              ${self.packages.${system}.netboxd}/bin/netbox-plane -render -config ${configFile} > "$out"
            '';
          hostNftDefault = hostFixture "netbox-check-host.nft" {
            bypass_cidrs = [ "10.0.0.0/8" "192.168.0.0/16" ];
            extra_proxied_cidrs = [ "192.168.50.0/24" ];
            routing.protectedCIDRs = [ "203.0.113.0/24" ];
          };
          hostNftEdge = hostFixture "netbox-check-host-edge.nft" { intercept_dns = false; };

          innerNftTproxy = pkgs.writeText "netbox-check-inner-tproxy.nft" (nftRules.mkInnerTable {
            transparentMode = "tproxy";
            hostAddress = "10.233.1.1";
            localAddress = "10.233.1.2";
            proxyPort = 7895;
          });

          innerNftTun = pkgs.writeText "netbox-check-inner-tun.nft" (nftRules.mkInnerTable {
            transparentMode = "tun";
            hostAddress = "10.233.1.1";
            localAddress = "10.233.1.2";
            proxyPort = 7895;
          });

          mkHost = extraCfg: nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              ({ lib, ... }: {
                system.stateVersion = "25.11";
                # Build host system closure without pulling host kernel/firmware in non-NixOS test environments.
                boot.isContainer = true;
                networking.hostName = "netbox-check-host";
                networking.nftables.enable = true;
                networking.networkmanager.enable = true;
                # Exercise extraForwardRules path under forward policy drop as well.
                networking.firewall.filterForward = lib.mkDefault true;

                services.net-box = lib.mkMerge [
                  {
                    enable = true;
                    routing.localDomains = [ ".lan" ];
                    routing.localDNS = [ "192.168.1.1" ];
                    extraProxiedCIDRs = [ "192.168.50.0/24" ];
                    reverseForwards = [
                      { protocol = "tcp"; listenPort = 2222; hostPort = 22; }
                      { protocol = "udp"; listenPort = 5353; hostPort = 5353; }
                    ];
                    vpn.tailscale.enable = true;
                    vpn.tailscale.acceptRoutes = true;
                    vpn.wireguard = {
                      enable = true;
                      useUserspace = true;
                      interfaceName = "wg0";
                    };
                    vpn.easytier = {
                      enable = true;
                      networkName = "netbox-test-net";
                      ipv4 = "10.144.144.10/24";
                    };
                    vpn.extra.zt = {
                      enable = true;
                      interfacePrefixes = [ "zt" ];
                      staticCIDRs = [ "10.147.20.0/24" ];
                      privateDomains = [ ".zt.local" ];
                      unit = {
                        serviceConfig = {
                          ExecStart = "${pkgs.coreutils}/bin/true";
                          Type = "simple";
                        };
                      };
                    };
                  }
                  extraCfg
                ];
              })
            ];
          };

          customDirHost = (mkHost { dataDir = "/srv/net-box-data"; }).config;

          # Upstream DCIM NetBox enabled simultaneously with services.net-box (no disabledModules).
          coexistSystem = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              ({ ... }: {
                system.stateVersion = "25.11";
                boot.isContainer = true;
                services.net-box = {
                  enable = true;
                  transparentMode = "tun";
                };
                services.netbox = {
                  enable = true;
                  secretKeyFile = "/run/secrets/netbox-dcim-secret";
                };
              })
            ];
          };

          hostSystem = mkHost { transparentMode = "tproxy"; };
          hostSystemTun = mkHost { transparentMode = "tun"; };

          hcfg = hostSystem.config;
          tcfg = hostSystemTun.config;
          cpath = hcfg.containers.net-box.path;
          tunCpath = tcfg.containers.net-box.path;
          top = hcfg.system.build.toplevel;
          tunTop = tcfg.system.build.toplevel;
        in {
          host-toplevel = top;
          container-toplevel = cpath;
          host-toplevel-tun = tunTop;
          container-toplevel-tun = tunCpath;

          # Go unit tests with -race plus real `sing-box check` binary in Nix sandbox.
          go-tests =
            (mkNetboxd pkgs).overrideAttrs (old: {
              pname = "netboxd-go-tests";
              doCheck = true;
              nativeCheckInputs = [ pkgs.sing-box ];
              checkPhase = ''
                runHook preCheck
                export GOFLAGS=''${GOFLAGS//-trimpath/}
                export SING_BOX_BIN=${pkgs.sing-box}/bin/sing-box
                export HOME=$TMPDIR
                go test -race ./...
                runHook postCheck
              '';
            });

          # Validates both tproxy and tun nftables rules on a real LKL kernel compiled with firewall/TPROXY
          # support (works on build machines whose host kernel lacks CONFIG_NFT_TPROXY).
          nftables-lkl =
            pkgs.runCommand "netbox-nftables-lkl-check"
              {
                nativeBuildInputs = [
                  buildPkgs.nftables
                  buildPkgs.gnugrep
                ];
              } ''
              NFT=${buildPkgs.nftables}/bin/nft
              export LD_PRELOAD="${buildPkgs.libredirect}/lib/libredirect.so ${buildPkgs.lklWithFirewall.lib}/lib/liblkl-hijack.so"

              # 1. Expression/batch dry-run check via NixOS's standard nft --check mechanism
              for f in ${hostNftDefault} ${hostNftEdge} ${innerNftTproxy} ${innerNftTun}; do
                "$NFT" --check --file "$f"
              done

              # 2. Real rule installation + readback inside LKL netlink kernel (one kernel per nft process)
              "$NFT" -i > host.txt <<EOF
              include "${hostNftDefault}"
              list table inet netbox
              EOF
              grep -q 'type route hook output' host.txt
              grep -q 'masquerade' host.txt
              grep -q 've-net-box' host.txt

              "$NFT" -i > host-edge.txt <<EOF
              include "${hostNftEdge}"
              list table inet netbox
              EOF
              grep -q 'type route hook output' host-edge.txt

              "$NFT" -i > inner-tproxy.txt <<EOF
              include "${innerNftTproxy}"
              list table inet netbox-in
              EOF
              grep -q 'tproxy ip to 127.0.0.1:7895' inner-tproxy.txt
              grep -Eq '0x0*324|mark set 804' inner-tproxy.txt

              "$NFT" -i > inner-tun.txt <<EOF
              include "${innerNftTun}"
              list table inet netbox-in
              EOF
              grep -Eq '0x0*325|mark set 805' inner-tun.txt

              touch $out
            '';

          module-assertions =
            # Force full module merge and NixOS assertion evaluation of the coexist toplevel.
            assert (coexistSystem.config.systemd.services.netbox.serviceConfig.User == "netbox");
            assert (coexistSystem.config.services.netbox.dataDir != coexistSystem.config.services.net-box.dataDir);
            assert coexistSystem.config.services.netbox.dataDir == "/var/lib/netbox";
            assert coexistSystem.config.services.net-box.dataDir == "/var/lib/net-box";
            assert (coexistSystem.config.systemd.services ? netbox);
            assert (coexistSystem.config.systemd.services ? net-box-redirect);
            assert (coexistSystem.config.containers ? net-box);
            assert (customDirHost.containers.net-box.bindMounts."/srv/net-box-data".hostPath == "/srv/net-box-data");
            assert (customDirHost.containers.net-box.bindMounts."/srv/net-box-data".mountPoint == "/srv/net-box-data");
            assert (hcfg.systemd.services ? net-box-guard);
            assert (builtins.deepSeq coexistSystem.config.system.build.toplevel.drvPath true);
            assert hcfg.containers.net-box.privateNetwork == true;
            assert hcfg.containers.net-box.hostAddress == "10.233.1.1";
            assert hcfg.containers.net-box.localAddress == "10.233.1.2";
            assert hcfg.containers.net-box.bindMounts."/var/lib/net-box".hostPath == "/var/lib/net-box";
            assert hcfg.containers.net-box.bindMounts."/var/lib/net-box".isReadOnly == false;
            assert hcfg.containers.net-box.privateUsers == "no";
            assert hcfg.containers.net-box.enableTun == true;
            assert hcfg.boot.enableContainers == true;
            assert (builtins.elem "CAP_NET_ADMIN" hcfg.containers.net-box.additionalCapabilities);
            assert hcfg.systemd.services.net-box-redirect.bindsTo == [ "container@net-box.service" ];
            assert hcfg.systemd.services.net-box-redirect.partOf == [ "container@net-box.service" ];
            assert hcfg.systemd.services.net-box-redirect.unitConfig.ConditionPathExists == "!/run/net-box/redirect-disabled";
            assert hcfg.systemd.timers.net-box-watchdog.timerConfig.OnUnitActiveSec == "3s";
            assert (builtins.elem "timers.target" hcfg.systemd.timers.net-box-watchdog.wantedBy);
            assert (lib.hasInfix "iifname \"ve-net-box\"" hcfg.networking.firewall.extraForwardRules);
            assert (lib.hasInfix "iifname \"ve-net-box\" accept" hcfg.networking.firewall.extraReversePathFilterRules);
            assert (lib.hasInfix "iifname \"ve-net-box\" ip daddr 10.233.1.1 accept" hcfg.networking.firewall.extraInputRules);
            assert (builtins.elem 22 hcfg.networking.firewall.interfaces."ve-net-box".allowedTCPPorts);
            assert (builtins.elem 5353 hcfg.networking.firewall.interfaces."ve-net-box".allowedUDPPorts);
            assert hcfg.containers.net-box.specialArgs.netboxSettings.dataDir == "/var/lib/net-box";
            assert hcfg.containers.net-box.specialArgs.netboxSettings.transparentMode == "tproxy";
            assert tcfg.containers.net-box.specialArgs.netboxSettings.transparentMode == "tun";
            assert (lib.hasInfix "NM_UNMANAGED" hcfg.services.udev.extraRules);
            pkgs.runCommand "netbox-module-assertions" {
              nativeBuildInputs = [ self.packages.${system}.netboxd pkgs.sing-box pkgs.jq ];
            } ''
              # Artifact-level assertions on built toplevels (run inside Nix sandbox)
              grep -q -- "--bind=/srv/net-box-data" ${customDirHost.environment.etc."nixos-containers/net-box.conf".source}
              grep -q -- "-listen 10.233.1.2:9090" ${cpath}/etc/systemd/system/netboxd.service
              grep -q "/var/lib/net-box/sing-box/config.json" ${cpath}/etc/systemd/system/sing-box.service.d/overrides.conf
              if grep -q 'RUNTIME_DIRECTORY} run' ${cpath}/etc/systemd/system/sing-box.service.d/overrides.conf; then
                echo "sing-box must not use /run/sing-box NixOS default config path" >&2
                exit 1
              fi
              grep -q "Upholds=net-box-net.service" ${cpath}/etc/systemd/system/sing-box.service.d/overrides.conf
              grep -q "BindsTo=sing-box.service" ${cpath}/etc/systemd/system/net-box-net.service
              grep -q "ExecStopPost=" ${cpath}/etc/systemd/system/net-box-net.service

              # Anti-leak blackhole ip rule must be present in both tproxy and tun net-box-net scripts
              TPROXY_NET_START=$(awk -F= '/^ExecStart=/{print $2}' ${cpath}/etc/systemd/system/net-box-net.service)
              TUN_NET_START=$(awk -F= '/^ExecStart=/{print $2}' ${tunCpath}/etc/systemd/system/net-box-net.service)
              grep -q "fwmark 804 blackhole" "$TPROXY_NET_START"
              grep -q "fwmark 805 blackhole" "$TUN_NET_START"
              grep -q "priority 806 fwmark 805 blackhole" "$TUN_NET_START"
              # Check the actual first-boot documents, including DNS priority before netboxd runs.
              for cfg in ${cpath}/etc/net-box/bootstrap-sing-box.json ${tunCpath}/etc/net-box/bootstrap-sing-box.json; do
                sing-box check -c "$cfg"
                jq -e '
                  .dns as $dns |
                  [ $dns.rules[:3][] | . as $rule |
                    [$rule.domain, $rule.domain_suffix,
                     ($dns.servers[] | select(.tag == $rule.server) | .server)]
                  ] == [
                    [["lan"], [".lan"], "192.168.1.1"],
                    [["ts.net"], [".ts.net"], "100.100.100.100"],
                    [["zt.local"], [".zt.local"], "100.100.100.100"]
                  ] and
                  $dns.rules[3].inbound == ["dns-in", "dns-host"] and
                  $dns.rules[4].server == "fakeip"
                ' "$cfg"
              done
              jq -e 'any(.inbounds[]; .type == "tun")' ${tunCpath}/etc/net-box/bootstrap-sing-box.json
              jq -e 'all(.inbounds[]; .type != "tun")' ${cpath}/etc/net-box/bootstrap-sing-box.json

              # netboxd runtime settings JSON: snake_case tags matching internal/config/config.go
              NBJSON=$(readlink -f ${cpath}/etc/net-box/netboxd.json)
              test -f "$NBJSON"
              jq -e '
                .host_address == "10.233.1.1" and
                .local_address == "10.233.1.2" and
                .management_port == 9090 and
                .routing.enabled == true and .remote.enable == false and
                .proxy_port == 7895 and
                .transparent_mode == "tproxy" and
                .intercept_dns == true and
                (.reverse_forwards | length) == 2 and
                (.reverse_forwards | any(.protocol == "tcp" and .listen_port == 2222 and .host_port == 22)) and
                .vpn.tailscale.enable == true and
                .vpn.tailscale.accept_routes == true and
                .vpn.tailscale.login_server == "" and
                .vpn.wireguard.enable == true and
                .vpn.wireguard.use_userspace == true and
                .vpn.wireguard.interface_name == "wg0" and
                .vpn.easytier.enable == true and
                .vpn.easytier.ipv4 == "10.144.144.10/24" and
                .vpn.easytier.dev_name == "et0" and
                .vpn.extra.zt.interface_prefixes == ["zt"] and
                .vpn.extra.zt.static_cidrs == ["10.147.20.0/24"] and
                (.sing_box_bin | test("/bin/sing-box$")) and
                (.tailscaled_bin | test("/bin/tailscaled$")) and
                (.wireguard_go_bin | test("/bin/wireguard-go$")) and
                (.easytier_bin | test("/bin/easytier-core$")) and
                (.wg_bin | test("/bin/wg$")) and
                (.ip_bin | test("/bin/ip$")) and
                (.nft_bin | test("/bin/nft$")) and
                (.systemctl_bin | test("/bin/systemctl$"))
              ' "$NBJSON" >/dev/null

              # No secret strings from anywhere leak into netboxd.json (only paths allowed)
              ! grep -qi 'BEGIN ' "$NBJSON"

              # Custom VPN systemd unit materialized inside container
              test -f ${cpath}/etc/systemd/system/net-box-vpn-zt.service
              grep -q "ExecStart=" ${cpath}/etc/systemd/system/net-box-vpn-zt.service
              test -L ${cpath}/etc/systemd/system/multi-user.target.wants/net-box-vpn-zt.service

              # netboxd systemd unit loads config file
              grep -q -- "-config /etc/net-box/netboxd.json" ${cpath}/etc/systemd/system/netboxd.service

              grep -q "ConditionPathExists=!/run/net-box/redirect-disabled" ${top}/etc/systemd/system/net-box-redirect.service
              grep -q "BindsTo=container@net-box.service" ${top}/etc/systemd/system/net-box-redirect.service
              test -e ${top}/etc/systemd/system/timers.target.wants/net-box-watchdog.timer

              grep -q "PRIVATE_NETWORK=1" ${top}/etc/nixos-containers/net-box.conf
              grep -q -- "--bind=/var/lib/net-box" ${top}/etc/nixos-containers/net-box.conf
              ! test -e ${top}/etc/nixos-containers/netbox.conf
              ! test -e ${top}/sw/bin/netbox
              grep -q -- "--bind=/dev/net/tun" ${top}/etc/nixos-containers/net-box.conf
              test -x ${top}/sw/bin/net-box
              grep -q '/api/v1/summary' ${top}/sw/bin/net-box
              grep -q 'reload)' ${top}/sw/bin/net-box

              ${self.packages.${system}.netboxd}/bin/netboxd -version
              touch $out
            '';
        });
    };
}
