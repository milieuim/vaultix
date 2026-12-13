#!/usr/bin/env bash
# Deploys a fixed profile with the vaultix on PATH and prints the result.
# Usage: run.sh manifest|profile
#   manifest: deploy the output of `vaultix plan`, as the NixOS module does.
#   profile:  deploy the legacy profile, which works with every vaultix version.
# Compare the output with expected.json, or with the output of another vaultix.
set -euo pipefail
umask 022
input=${1:?usage: run.sh manifest|profile}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

tmp=$(mktemp -d "${TMPDIR:-/tmp}/vaultix-deploy-parity.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
inputs="$tmp/inputs" work="$tmp/work"
mkdir -p "$inputs" "$tmp/home" "$work/mount" # An existing mount point avoids a ramfs mount.
export HOME="$tmp/home" RUST_LOG=warn
cd "$inputs"

rage-keygen -o admin.key 2>/dev/null
recipient=$(rage-keygen -y admin.key)
ssh-keygen -q -t ed25519 -N '' -C vaultix-deploy-parity -f host-key
printf 'plain value\n' | rage -r "$recipient" -o plain.age
printf '  padded value  \n' | rage -r "$recipient" -o padded.age
a=$(printf 'a%.0s' {1..64}) b=$(printf 'b%.0s' {1..64}) c=$(printf 'c%.0s' {1..64})
printf 'x={{ %s }} y={{ %s }} z={{ %s }}\n' "$a" "$b" "$c" | rage -r "$recipient" -o insert.age
echo '{ outputs = _: { }; }' > flake.nix
python3 "$here/profile.py" "$inputs" "$work"
vaultix --flake-root "$inputs" -p profile.json renc -i "$inputs/admin.key" -c "$inputs/cache" > renc.log 2>&1 || {
  cat renc.log >&2
  exit 1
}

case $input in
manifest) vaultix -p profile.json plan > deploy.json ;;
profile) cp profile.json deploy.json ;;
*) echo "unknown input: $input" >&2 && exit 2 ;;
esac
# Older versions log to stdout.
deploy() { vaultix -p deploy.json deploy "$@" >> deploy.log 2>&1 || { cat deploy.log >&2 && exit 1; }; }
# Two generations of each phase, in both orders.
deploy --early
deploy
deploy
deploy --early
if grep ERROR deploy.log >&2; then
  echo "deploy logged errors" >&2
  exit 1
fi
python3 "$here/snapshot.py" "$work"
