{
  description = "netbox: NixOS lightweight transparent proxy and multi mesh-VPN integration container";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;

      mkNetboxd = pkgs: pkgs.buildGoModule {
        pname = "netboxd";
        version = "0.1.0";
        src = self;
        subPackages = [ "cmd/netboxd" ];
        vendorHash = null;
        ldflags = [ "-s" "-w" ];
        meta = {
          description = "Management daemon and embedded web UI for netbox";
          mainProgram = "netboxd";
        };
      };
    in
    {
      packages = forAllSystems (system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in {
          netboxd = mkNetboxd pkgs;
          default = self.packages.${system}.netboxd;
        });

      nixosModules = {
        default = ./modules/default.nix;
        netbox = ./modules/default.nix;
      };

      devShells = forAllSystems (system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in {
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

          hostSystem = nixpkgs.lib.nixosSystem {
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

                services.netbox = {
                  enable = true;
                  reverseForwards = [
                    { protocol = "tcp"; listenPort = 2222; hostPort = 22; }
                  ];
                  vpn.tailscale.enable = true;
                };
              })
            ];
          };

          hcfg = hostSystem.config;
          cpath = hcfg.containers.netbox.path;
          top = hcfg.system.build.toplevel;
        in {
          host-toplevel = top;
          container-toplevel = cpath;

          module-assertions =
            assert hcfg.containers.netbox.privateNetwork == true;
            assert hcfg.containers.netbox.hostAddress == "10.233.1.1";
            assert hcfg.containers.netbox.localAddress == "10.233.1.2";
            assert hcfg.containers.netbox.bindMounts."/var/lib/netbox".hostPath == "/var/lib/netbox";
            assert hcfg.containers.netbox.bindMounts."/var/lib/netbox".isReadOnly == false;
            assert hcfg.containers.netbox.privateUsers == "no";
            assert hcfg.containers.netbox.enableTun == true;
            assert hcfg.boot.enableContainers == true;
            assert (builtins.elem "CAP_NET_ADMIN" hcfg.containers.netbox.additionalCapabilities);
            assert hcfg.systemd.services.netbox-redirect.bindsTo == [ "container@netbox.service" ];
            assert (builtins.elem 22 hcfg.networking.firewall.interfaces."ve-netbox".allowedTCPPorts);
            assert hcfg.containers.netbox.specialArgs.netboxSettings.dataDir == "/var/lib/netbox";
            assert (lib.hasInfix "NM_UNMANAGED" hcfg.services.udev.extraRules);
            pkgs.runCommand "netbox-module-assertions" {
              nativeBuildInputs = [ self.packages.${system}.netboxd ];
            } ''
              # Artifact-level assertions on built toplevels (run inside Nix sandbox)
              grep -q "/var/lib/netbox/sing-box/config.json" ${cpath}/etc/systemd/system/sing-box.service.d/overrides.conf
              if grep -q 'RUNTIME_DIRECTORY} run' ${cpath}/etc/systemd/system/sing-box.service.d/overrides.conf; then
                echo "sing-box must not use /run/sing-box NixOS default config path" >&2
                exit 1
              fi
              grep -q "PRIVATE_NETWORK=1" ${top}/etc/nixos-containers/netbox.conf
              grep -q -- "--bind=/var/lib/netbox" ${top}/etc/nixos-containers/netbox.conf
              grep -q -- "--bind=/dev/net/tun" ${top}/etc/nixos-containers/netbox.conf
              test -f ${top}/etc/systemd/system/netbox-redirect.service.d/overrides.conf || test -x ${top}/sw/bin/netbox

              ${self.packages.${system}.netboxd}/bin/netboxd -version
              touch $out
            '';
        });
    };
}
