{
  config,
  options,
  pkgs,
  lib,
  ...
}@args:
let
  inherit (lib)
    all
    types
    mkOption
    isPath
    readFile
    hasAttr
    literalMD
    warn
    literalExpression
    mkIf
    assertMsg
    mkOptionType
    ;
  inherit (config.users) users;

  cfg = config.vaultix;

  # Using systemd instead of activationScript. Required.
  sysusers = assertMsg (
    options.systemd ? sysusers && (config.systemd.sysusers.enable || config.services.userborn.enable)
  ) "`systemd.sysusers` or `services.userborn` must be enabled.";

  flakeType = mkOptionType {
    name = "flake";
    check = f: f._type or null == "flake";
    merge = lib.options.mergeEqualOption;
  };

  settingsType = types.submodule (submod: {
    options = {

      flake = mkOption {
        type = flakeType;
        default = args.self or args.inputs.self;
        defaultText = literalMD "`self` or `inputs.self` from `specialArgs`";
        description = ''
          The flake this configuration is part of. Used to locate re-encrypted secret cache.
          Set this if you don't pass `self` or `inputs` via `specialArgs`.
        '';
        example = literalExpression "self";
      };

      cacheInStore = mkOption {
        type = types.path;
        readOnly = true;
        default =
          let
            path = lib.concatMapStrings (x: "/" + x) [
              cfg.settings.flake
              cfg.settings.flake.vaultix.cache
              config.networking.hostName
            ];
          in
          if builtins.pathExists path then
            builtins.path {
              inherit path;
            }
          else
            warn ''
              path not exist: ${path}; Will auto create if you're running `renc`, else the build will fail.
            '' pkgs.emptyDirectory;

        defaultText = literalExpression "path in store";
        description = ''
          Secrets re-encrypted by each host public key. In nix store.
        '';
      };

      decryptedDir = mkOption {
        type = types.path;
        default = "/run/vaultix";
        defaultText = literalExpression "/run/vaultix";
        description = ''
          Folder where secrets are symlinked to.
        '';
      };

      decryptedDirForUser = mkOption {
        type = types.path;
        default = "/run/vaultix-for-user";
        defaultText = literalExpression "/run/vaultix-for-user";
        description = ''
          Folder where decrypted secrets for user are symlinked to.
          Secrets for user means it decrypt and extract before users
          created.
        '';
      };

      decryptedMountPoint = mkOption {
        type =
          types.addCheck types.str (
            s:
            (builtins.match "[ \t\n]*" s) == null # non-empty
            && (builtins.match ".+/" s) == null
          ) # without trailing slash
          // {
            description = "${types.str.description} (with check: non-empty without trailing slash)";
          };
        default = "/run/vaultix.d";
        defaultText = literalExpression "/run/vaultix.d";
        description = ''
          Where secrets are created before they are symlinked to {option}`vaultix.settings.decryptedDir`
        '';
      };

      hostKeys = mkOption {
        type = lib.types.listOf (
          lib.types.coercedTo lib.types.path
            (p: {
              path = toString p;
              type = "age";
            })
            (
              lib.types.coercedTo lib.types.str (s: {
                path = s;
                type = "age";
              }) lib.types.attrs
            )
        );
        default = config.services.openssh.hostKeys;
        defaultText = literalExpression "config.services.openssh.hostKeys";
        description = ''
          Host private key (identity) paths used for decrypting secrets while deploying.
          Defaults to `config.services.openssh.hostKeys`.

          For SSH host keys (Ed25519 or RSA):
          ```nix
          [
            {
              path = "/path/to/ssh_host_ed25519_key";
              type = "ed25519";
            }
          ]
          ```

          For age identity files (standard age keys or age plugins like TPM):
          ```nix
          [
            {
              path = "/etc/age-tpm/identity.txt";
              type = "age";
            }
          ]
          ```
          Or simply:
          ```nix
          [ "/etc/age-tpm/identity.txt" ]
          ```
        '';
      };

      hostIdentifier = mkOption {
        type = types.str;
        default = config.networking.hostName;
        defaultText = literalExpression "config.networking.hostName";
        readOnly = true;
        description = ''
          Host identifier
        '';
      };
      hostPubkey = mkOption {
        type = with types; coercedTo path (x: if isPath x then readFile x else x) str;
        example = literalExpression "./secrets/host1.pub";
        description = ''
          str or path that contains host public key.
          example:
          "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI....."
          "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpq....."
          "/etc/ssh/ssh_host_ed25519_key.pub"
        '';
      };
    };
  });

  inherit
    (import ./secretType.nix {
      inherit
        lib
        cfg
        users
        ;
    })
    secretType
    ;
in
{
  imports = [ ./template.nix ];

  options.vaultix = {

    package = mkOption { defaultText = literalMD "`packages.vaultix` from this flake"; };

    settings = mkOption {
      type = settingsType;
      default = { };
      description = ''
        Attrset of settings.
      '';
    };

    secrets = mkOption {
      type = types.attrsOf secretType;
      default = { };
      description = ''
        Attrset of secrets.
      '';
    };

    beforeUserborn = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = ''
        List of id of items needed before user init
      '';
    };

    extraPackages = mkOption {
      type = types.listOf types.package;
      default = [ ];
      example = literalExpression "[ pkgs.age-plugin-tpm ]";
      description = ''
        Extra packages (such as age plugins like `pkgs.age-plugin-tpm` or `pkgs.age-plugin-yubikey`)
        to include in PATH for Vaultix activation services and check report generation.
      '';
    };
  };

  options.vaultix-debug = mkOption {
    type = types.unspecified;
    default = cfg;
  };

  config =
    let
      legacyProfile = pkgs.writeTextFile {
        name = "secret-meta-${config.networking.hostName}";
        # `settings.flake` would pull the whole flake source into the system closure.
        text = builtins.toJSON (cfg // { settings = removeAttrs cfg.settings [ "flake" ]; });
      };

      profile = pkgs.runCommandLocal "secret-deployment-plan-${config.networking.hostName}" {
        nativeBuildInputs = cfg.extraPackages;
      } "${lib.getExe cfg.package} -p ${legacyProfile} plan > $out";
    in
    mkIf sysusers (
      let
        deployRequisites = [
          ("CACHE=" + cfg.settings.cacheInStore)
          ("CHECK_RESULT=" + profile)
        ];
      in
      {

        systemd.services.vaultix-activate = {
          wantedBy = [ "sysinit.target" ];
          after = [ "systemd-sysusers.service" ];
          path = cfg.extraPackages;
          unitConfig.DefaultDependencies = "no";
          serviceConfig = {
            Type = "oneshot";
            Environment = deployRequisites;
            ExecStart = "${lib.getExe cfg.package} -p ${profile} deploy";
            RemainAfterExit = true;
          };
        };

        systemd.services.vaultix-activate-before-user = mkIf (cfg.beforeUserborn != [ ]) {
          wantedBy = [ "systemd-sysusers.service" ];
          before = [ "systemd-sysusers.service" ];
          path = cfg.extraPackages;
          unitConfig.DefaultDependencies = "no";

          serviceConfig = {
            Type = "oneshot";
            Environment = deployRequisites;
            ExecStart = "${lib.getExe cfg.package} -p ${profile} deploy --early";
            RemainAfterExit = true;
          };
        };

        assertions = [
          {
            assertion = all (b: b) (
              map (i: hasAttr i cfg.templates || hasAttr i cfg.secrets) cfg.beforeUserborn
            );
            message = "one or more element of `beforeUserborn` not found in either templates or secrets.";
          }
        ];
      }
    );
}
