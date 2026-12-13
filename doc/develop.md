# Development

## DevShell

```bash
nix develop
```

## Test

For testing basic functions with virtual machine:

```bash
nix run github:nix-community/nixos-anywhere -- --flake .#tester --vm-test
```

Run full test with `just full-test`

The deployment manifest check runs without a VM or root privileges. It generates
age and SSH identities, exercises the legacy profile and `renc` interface, then
removes the original ciphertext and administrator identity before testing both
deployment phases, templates, permissions and repeated generations:

```bash
nix build --no-link --option allow-import-from-derivation false .#checks.x86_64-linux.deployment-manifest-integration
```

The deploy parity check deploys a fixed profile twice per phase and compares every
resulting file, mode and generation link with `dev/deploy-parity/expected.json`.
Vaultix produced that file before deployment used a plan:

```bash
# Run the check
nix build --no-link --option allow-import-from-derivation false .#checks.x86_64-linux.deploy-parity
# Or print the result of the vaultix on PATH; this needs rage, ssh-keygen and python3
dev/deploy-parity/run.sh manifest > result.json
# Older versions have no `plan`; deploy the legacy profile with them instead
dev/deploy-parity/run.sh profile > result-old.json
```

## Deployment manifests

The NixOS module prepares a deployment plan in an ordinary build using
`vaultix -p <legacy-profile.json> plan`. This does not use import from derivation
or a Nix plugin, and the `edit`, `renc` and `nixos-rebuild` workflow is unchanged.

The plan (`schemaVersion` 2) holds only what activation needs: the host keys and,
for each phase, the host ciphertexts to decrypt, the `insert` steps, the secrets and
templates to install, and the placeholders of each template. Installation steps
contain the resolved target and the parsed mode. Activation does not read the
original ciphertexts, compute cache keys or look up placeholders. `plan` fails when
a host ciphertext is missing or a mode is not octal.

Each phase has its own values to decrypt. An early template can read a secret of
the normal phase without installing that secret early, and early activation does
not read unrelated ciphertexts of the normal phase.

`check` and `deploy` also accept a legacy profile, which they plan in memory. `renc`
needs the legacy profile. A manifest with another `schemaVersion` fails; the
manifest and the `vaultix` binary come from the same system closure.

## Format

This repo follows `nixfmt-rfc-style` style, reformat with running `nixfmt .`.

## Lint

Lint with statix.
