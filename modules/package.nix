# Single source of truth for building netboxd via buildGoModule.
# Used by flake.nix packages/checks, modules/default.nix, and module fallbacks.
{ pkgs }:

let
  inherit (pkgs) lib;
  # Only Go sources, go.mod/go.sum and embedded web assets participate in src.
  # Editing NixOS modules therefore never invalidates the Go build cache.
  goSrc = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../cmd
      ../internal
      ../web
      ../go.mod
      ../go.sum
    ];
  };
in
pkgs.buildGoModule {
  pname = "netboxd";
  version = "0.4.1-dev";
  src = goSrc;
  subPackages = [ "cmd/netboxd" "cmd/netbox-plane" ];
  vendorHash = "sha256-6n8b7pFj7Ihcgrrgj6Fl3mtiCuA9G6P1s6IlwApVPz8=";
  ldflags = [
    "-s"
    "-w"
    "-X main.version=0.4.1-dev"
  ];
  meta = {
    description = "Management daemon and embedded web UI for netbox";
    mainProgram = "netboxd";
  };
}
