{
  inputs,
  self,
  pkgs,
}:
let
  inherit (pkgs) lib;
  systems = [
    "x86_64-linux"
    "aarch64-linux"
  ];
  legacy = {
    extraPackages = [ pkgs.hello ];
    pinentryPackage = pkgs.hello;
  };
  empty = {
    extraPackages = [ ];
    pinentryPackage = null;
  };
  packages = p: {
    extraPackages = [ p.coreutils ];
    pinentryPackage = p.bash;
  };

  apps =
    old: perSystem:
    (inputs.flake-parts.lib.mkFlake
      {
        inherit inputs;
        # Check deprecations without printing warnings for the fixtures during flake check.
        specialArgs.lib = lib // {
          warnIf =
            condition: message:
            if lib.hasPrefix "flake.vaultix." message then
              assert
                condition
                == lib.any (name: lib.hasPrefix "flake.vaultix.${name} " message) (builtins.attrNames old);
              lib.id
            else
              lib.warnIf condition message;
        };
      }
      {
        inherit systems;
        imports = [ self.flakeModules.default ];
        flake.vaultix = old // {
          identity = "/nonexistent/vaultix-identity";
          nodes = { };
        };
        perSystem = { pkgs, ... }: { vaultix = perSystem pkgs; };
      }
    ).vaultix.app;

  check =
    actual: expected:
    lib.all (
      system:
      let
        inherit (expected inputs.nixpkgs.legacyPackages.${system}) extraPackages pinentryPackage;
        checkApp =
          app:
          let
            text = actual.${system}.${app}.text;
            lines = lib.splitString "\n" text;
          in
          assert builtins.elem "export PATH=${lib.makeBinPath extraPackages}:$PATH" lines;
          if pinentryPackage == null then
            !(lib.hasInfix "PINENTRY_PROGRAM=" text)
          else
            builtins.elem "export PINENTRY_PROGRAM=${lib.getExe pinentryPackage}" lines;
      in
      checkApp "edit" && checkApp "renc"
    ) systems;
in
assert check (apps { } (_: { })) (_: empty);
assert check (apps { } packages) packages;
assert check (apps legacy (_: { })) (_: legacy);
assert check (apps legacy packages) packages;
assert check (apps legacy (p: {
  extraPackages = [ p.coreutils ];
})) (p: legacy // { extraPackages = [ p.coreutils ]; });
assert check (apps legacy (_: empty)) (_: empty);
assert check (apps { extraPackages = [ ]; } (_: { })) (_: empty);
pkgs.runCommand "vaultix-flake-module-packages" { } "touch $out"
