{
  inputs,
  self,
  ...
}:
{
  perSystem =
    {
      pkgs,
      self',
      system,
      ...
    }:
    let
      craneLib = inputs.crane.mkLib pkgs;
      src = craneLib.cleanCargoSource self;

      pinentryMock = pkgs.writeShellScript "vaultix-test-pinentry" ''
        printf 'OK\n'
        while IFS= read -r command; do
          case "$command" in
            GETPIN)
              printf 'GETPIN\n' >> "$PINENTRY_LOG"
              printf 'D %s\nOK\n' "$TEST_PASSPHRASE"
              ;;
            BYE)
              printf 'OK\n'
              exit 0
              ;;
            *) printf 'OK\n' ;;
          esac
        done
      '';
      editorMock = pkgs.writeShellScript "vaultix-test-editor" ''
        if [ "$TEST_EDITOR_MODE" = replace ]; then
          printf 'edited secret\n' > "$1"
        fi
      '';

      commonArgs = {
        inherit src;
        nativeBuildInputs = [
          pkgs.rustPlatform.bindgenHook
        ]
        ++ pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.mold;
        strictDeps = true;
      };
      cargoVendorDir = craneLib.vendorCargoDeps { cargoLock = self + "/Cargo.lock"; };
      cargoArtifacts = craneLib.buildDepsOnly commonArgs;

      # Each check uses the production Rust file as the entire verification crate.
      verify =
        name: source: minimum:
        pkgs.runCommand "verify-${name}"
          {
            nativeBuildInputs = [
              (pkgs.callPackage ./verus.nix { })
              pkgs.jq
            ];
          }
          ''
            verus --no-cheating --crate-type lib --crate-name ${name} --edition 2024 \
              --output-json ${source} > result.json
            jq '."verification-results"' result.json | tee "$out"
            # Guard against silently verifying an empty crate if the annotations drift.
            jq -e '.success and ."is-verifying-entire-crate" and .verified >= ${toString minimum}' "$out"
          '';
    in
    {
      checks = {
        flake-module-packages = import ./flake-module-packages.nix { inherit inputs self pkgs; };

        # Audit dependencies
        crate-audit = craneLib.cargoAudit {
          inherit src cargoVendorDir;
          advisory-db = inputs.advisory-db;
          # RUSTSEC-2023-0071: Marvin Attack: potential key recovery through timing sidechannels
          # https://github.com/RustCrypto/RSA/issues/626
          cargoAuditExtraArgs = "--ignore RUSTSEC-2023-0071";
        };

        crate-nextest = craneLib.cargoNextest (
          commonArgs
          // {
            inherit cargoArtifacts cargoVendorDir;
            partitions = 1;
            partitionType = "count";
            cargoNextestPartitionsExtraArgs = "--no-tests=pass";
          }
        );

        # A path-valued `flake.vaultix.identity` in the flake source must be a
        # dependency of the generated edit/renc wrappers, because Nix does not
        # always copy the flake source to the store. The build sandbox contains
        # only dependencies, so the build fails if the identity is not one.
        identity-path-store-context =
          let
            # A path outside the store can be a private key, so it must not be copied.
            outside = /nonexistent/vaultix-identity;
            outsideIdentity =
              (inputs.flake-parts.lib.mkFlake { inherit inputs; } {
                systems = [ ];
                imports = [ self.flakeModules.default ];
                flake.vaultix.identity = outside;
              }).vaultix.identity;

            # The same for users without flake-parts.
            configureEdit =
              identity:
              (self.configure {
                inherit identity;
                nodes = { };
                systems = [ system ];
              }).app.${system}.edit;
          in
          assert outsideIdentity == toString outside;
          assert !builtins.hasContext outsideIdentity;
          assert pkgs.lib.hasInfix "--identity ${toString outside} " (configureEdit outside).text;
          pkgs.runCommand "vaultix-identity-path-store-context"
            {
              inherit (self.vaultix) identity;
              configureEdit = configureEdit ./test_key/key.age;
            }
            ''
              if [ ! -r "$identity" ]; then
                echo "flake.vaultix.identity is not a build dependency: $identity" >&2
                exit 1
              fi
              identity=$(sed -n 's/.*--identity \([^ ]*\).*/\1/p' "$configureEdit/bin/edit-secret")
              if [ ! -r "$identity" ]; then
                echo "the identity of vaultix.configure is not a build dependency: $identity" >&2
                exit 1
              fi
              touch "$out"
            '';

        deployment-manifest-integration =
          pkgs.runCommand "vaultix-deployment-manifest-integration"
            {
              nativeBuildInputs = [
                self'.packages.default
                pkgs.rage
                pkgs.openssh
                pkgs.python3
                pkgs.coreutils
              ];
            }
            ''
              bash ${./manifest-integration.sh}
              touch "$out"
            '';

        # Deployment results must match expected.json, which Vaultix produced before
        # the deployment plan. See dev/deploy-parity/run.sh.
        deploy-parity =
          pkgs.runCommand "vaultix-deploy-parity"
            {
              nativeBuildInputs = [
                self'.packages.default
                pkgs.rage
                pkgs.openssh
                pkgs.python3
                pkgs.diffutils
              ];
            }
            ''
              for input in manifest profile; do
                bash ${./deploy-parity}/run.sh "$input" > "$input.json"
                diff -u ${./deploy-parity/expected.json} "$input.json"
              done
              touch "$out"
            '';

        identity-edit-integration =
          pkgs.runCommand "vaultix-identity-edit-integration"
            {
              nativeBuildInputs = [
                self'.packages.default
                pkgs.rage
                pkgs.coreutils
                pkgs.gnugrep
              ];
            }
            ''
              set -euo pipefail
              mkdir -p home tmp
              export HOME="$PWD/home" TMPDIR="$PWD/tmp"
              export PINENTRY_PROGRAM="${pinentryMock}"
              export PINENTRY_LOG="$PWD/pinentry.log"
              export TEST_PASSPHRASE=test-passphrase
              export VISUAL="${editorMock}" EDITOR="${editorMock}"
              export TEST_EDITOR_MODE=noop

              rage-keygen -o identity.txt
              recipient="$(rage-keygen -y identity.txt)"
              rage -p -o identity.age identity.txt
              printf 'original secret\n' > plaintext.txt
              rage -r "$recipient" -o secret.age plaintext.txt
              cp secret.age original.age

              : > "$PINENTRY_LOG"
              vaultix edit -i identity.txt secret.age
              cmp secret.age original.age
              test ! -s "$PINENTRY_LOG"

              export TEST_EDITOR_MODE=replace
              vaultix edit -i identity.age secret.age
              test -s "$PINENTRY_LOG"
              rage -d -i identity.txt -o decrypted.txt secret.age
              printf 'edited secret\n' > expected.txt
              cmp decrypted.txt expected.txt

              cp secret.age before-failure.age
              export TEST_PASSPHRASE=wrong-passphrase
              if vaultix edit -i identity.age secret.age 2> error.log; then
                echo 'wrong passphrase unexpectedly succeeded' >&2
                exit 1
              fi
              grep -q 'decrypt identity file' error.log
              cmp secret.age before-failure.age

              touch "$out"
            '';
      }
      # `tester` is x86_64 only.
      // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
        # The pinned Verus binary is available for x86_64 Linux.
        verus-renc = verify "selection" ../src/plan/selection.rs 4;
        verus-phase = verify "dependencies" ../src/profile/manifest/dependencies.rs 7;
        verus-plaintexts = verify "plaintexts" ../src/util/makeup/plaintexts.rs 5;

        # Hosts must not receive the flake source.
        host-closure-without-flake =
          let
            inherit (self.nixosConfigurations.tester.config.systemd) units;
            closure = pkgs.closureInfo {
              rootPaths = [
                units."vaultix-activate.service".unit
                units."vaultix-activate-before-user.service".unit
              ];
            };
          in
          pkgs.runCommand "vaultix-host-closure-without-flake"
            {
              # Without context, to not copy the source.
              flakeSource = builtins.unsafeDiscardStringContext self.outPath;
            }
            ''
              if ! grep -q -e '-secret-deployment-plan-tester$' ${closure}/store-paths; then
                echo "the closure does not contain the deployment plan of the test host" >&2
                exit 1
              fi
              if grep -q -e '-secret-meta-tester$' ${closure}/store-paths; then
                echo "the vaultix services depend on the unstripped legacy profile" >&2
                exit 1
              fi
              if grep -Fx "$flakeSource" ${closure}/store-paths; then
                echo "the vaultix services depend on the flake source" >&2
                exit 1
              fi
              touch "$out"
            '';
      };
    };
}
