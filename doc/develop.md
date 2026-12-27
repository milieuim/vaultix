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

The deploy parity check compares files, modes and generation links after each
phase with `dev/deploy-parity/expected.json`, recorded with Vaultix at `d6cf61a`.
It also starts with the normal phase in a fresh directory and checks that invalid
plans leave the previous generation intact. Manifest mode also checks trace output,
file and directory conflicts, a short write, and a failed first activation.

```bash
# Run the check
nix build --no-link --option allow-import-from-derivation false .#checks.x86_64-linux.deploy-parity
# Or print the result of the vaultix on PATH; this needs rage, ssh-keygen and python3
dev/deploy-parity/run.sh manifest > result.json
# Older versions have no `plan`; deploy the legacy profile with them instead
dev/deploy-parity/run.sh profile > result-old.json
```

## Verifying planning and plaintext caching with Verus

Run `just verify` on x86_64 Linux to check all three modules. Use
`just verify-renc`, `just verify-phase` or `just verify-plaintexts` for an
individual check. Nix fetches the pinned Verus release,
its matching Rust sysroot and the bundled Z3 solver. Ordinary Cargo builds need
none of these tools.

```bash
nix build --no-link -L --option allow-import-from-derivation false \
  .#checks.x86_64-linux.verus-renc .#checks.x86_64-linux.verus-phase \
  .#checks.x86_64-linux.verus-plaintexts
```

Cargo and Verus compile the same production functions. The `verus_only` flag
enables the specifications and proofs. Each flake check uses `--no-cheating`
and checks the verification count to detect missing proofs.
For rapid iteration with the matching upstream Verus installed, run the same
verification directly.

```bash
verus --no-cheating --crate-type lib --edition 2024 src/plan/selection.rs
verus --no-cheating --crate-type lib --edition 2024 src/profile/manifest/dependencies.rs
verus --no-cheating --crate-type lib --edition 2024 src/util/makeup/plaintexts.rs
```

### Re-encryption job selection

A declaration pairs a numeric host/recipient group and the full 32-byte cache
key with a source ID. For every prefix of the input, each declared key has a
job whose source ID is at most every declared ID for that key. Every job also
has a matching declaration in that prefix. Together these properties give
exactly one job per key and select the smallest declared source ID. The
`isolation` lemma proves that changes at other keys cannot affect this choice.
`order_independent` proves that permutations and duplicate declarations preserve
the result.

The proof starts after `RencPlan::create` assigns group numbers, resolves source
paths and calculates cache keys. It ends at the selected map. The verifier uses
Verus's standard library contracts for Rust collections. Run `cargo test --lib`
to exercise the surrounding conversions, including empty hosts, key rotation,
shared ciphertext and the byte order of the legacy cache filenames. Encryption,
cache publication and deployment are outside this proof.

### Phase dependencies

`PhasePlan::reference_ids` collects IDs from the selected phase's secret tasks
and template placeholder mappings. The proof starts with those strings. The
planner's `unique` function produces exactly the set of referenced IDs, comparing
string contents. Repeating a reference leaves the set unchanged. Distinct IDs
remain separate even if they refer to the same ciphertext.

The dependency check succeeds exactly when the reference set and the manifest's
`values` keys are equal. The proof also covers errors. A missing ID identifies
the first unsatisfied reference in task order. Once all references are present,
an extra ID identifies the first unreferenced entry in the supplied key order.

Phase selection, placeholder parsing, collecting the input slices, sorting the
IDs before resolution and accessing files are outside this proof. Run
`cargo test profile::manifest` to check how the planner and validator use these
functions, including cross-phase dependencies and diagnostic order.

### Plaintext cache lifetime

For each missing cache file, `renc` schedules one job for its source ID. The
manager counts these jobs before it starts preparing hosts. Verus checks that
each entry has a positive count equal to the number of outstanding jobs for
that source. A request preserves those counts. A successful release consumes
one occurrence and removes the entry on the last use. Releasing a source with
no outstanding jobs returns false and leaves the cache unchanged.

Only the first request for a scheduled source can reserve a decryption slot.
Filling the slot records a value for reuse. Leaving it empty records failure.
Neither another request nor a release can restore the initial state. If a host
fails partway through preparation, the caller still releases all its jobs,
including any that never reached decryption.

The proof covers the manager's operations on the supplied job IDs. The caller
builds the schedule, invokes age and hands `Arc` references to workers outside
the proof. A worker can retain the plaintext after the manager releases its
reference. The proof makes no guarantee about when the last worker drops its
reference or when memory is erased. Run `cargo test util::makeup` to exercise
the surrounding error paths, decryption counts and shared ownership.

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

`deploy` resolves only the sources required by the selected phase of a legacy
profile. `check` verifies the entire legacy cache. `renc` needs the legacy profile.
For prepared plans, `check` and `plan` validate modes and value references in
both phases. Each phase's `values` must contain exactly the IDs referenced by
its secret tasks and template placeholder mappings. Shared references count once.
An extra ID is rejected even if it points to a ciphertext used by another ID.
`deploy` validates only the selected phase before loading keys or decrypting any values.
The manifest and `vaultix` come from the same system closure and must agree on
`schemaVersion`.

## Format

This repo follows `nixfmt-rfc-style` style, reformat with running `nixfmt .`.

## Lint

Lint with statix.
