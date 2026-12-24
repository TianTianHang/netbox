{ pkgs, ... }:
let
  netboxd = pkgs.buildGoModule {
    pname = "netboxd";
    version = "0.1.0";
    src = ../.;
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
  imports = [ ./host.nix ];
  _module.args.netboxdPackage = netboxd;
}
