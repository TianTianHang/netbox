{ pkgs, ... }:
let
  netboxd = import ./package.nix { inherit pkgs; };
in
{
  imports = [ ./host.nix ];
  _module.args.netboxdPackage = netboxd;
}
