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

## Deployment manifests

The NixOS module prepares a versioned deployment manifest in an ordinary build
using `vaultix -p <legacy-profile.json> plan`. The output contains the deployment
metadata with each secret's `file` resolved to its host ciphertext. Activation
consumes this output directly; it does not reread the original ciphertext or
recalculate cache keys. This does not use import from derivation or require a Nix
plugin, and the existing `edit`, `renc` and `nixos-rebuild` workflow is unchanged.

`check` and `deploy` still accept legacy profiles. A manifest is a deployment
input and cannot replace an original profile for `renc`. The optional `plan`
command writes JSON to stdout and accepts an existing manifest for validation
and stable reserialization. Unsupported manifest versions fail explicitly.

Each deployment phase resolves its own decryption dependencies. An early template
can read a normal-phase secret without installing that secret early; unrelated
normal-phase ciphertext is not accessed by early activation. The manifest check
still validates the complete cache set during preparation/build.

## Format

This repo follows `nixfmt-rfc-style` style, reformat with running `nixfmt .`.

## Lint

Lint with statix.
