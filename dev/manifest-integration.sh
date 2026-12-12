#!/usr/bin/env bash
set -euo pipefail
umask 077

workdir="$(mktemp -d "${TMPDIR:-/tmp}/vaultix-manifest-integration.XXXXXXXX")"
trap 'rm -rf -- "$workdir"' EXIT
mkdir -p "$workdir/home" "$workdir/tmp" "$workdir/work"
export HOME="$workdir/home" TMPDIR="$workdir/tmp" RUST_LOG=warn
cd "$workdir/work"

rage-keygen -o admin.agekey
recipient="$(rage-keygen -y admin.agekey)"
ssh-keygen -q -t ed25519 -N '' -C vaultix-manifest-test -f host-key
printf 'manifest integration secret\n' | rage -r "$recipient" -o source.age
printf 'late phase secret\n' | rage -r "$recipient" -o source-late.age

# Write the legacy JSON contract directly, without production serialization or Nix.
python3 - <<'PY'
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd

work = Path.cwd()
owner = pwd.getpwuid(os.getuid()).pw_name
group = grp.getgrgid(os.getgid()).gr_name
mount = work / "mount"
mount.mkdir()  # An existing directory keeps deploy from attempting a ramfs mount.
(work / "flake.nix").write_text("{ outputs = _: {}; }\n")

profile = {
    "settings": {
        "decryptedMountPoint": str(mount),
        "decryptedDir": str(work / "decrypted"),
        "decryptedDirForUser": str(work / "decrypted-for-user"),
        "hostIdentifier": "test",
        "hostPubkey": (work / "host-key.pub").read_text().strip(),
        "hostKeys": [{"type": "ed25519", "path": str(work / "host-key")}],
        "cacheInStore": str(work / "cache" / "test"),
    },
    "secrets": {},
    "templates": {},
    "beforeUserborn": ["early-secret", "early-template"],
    "placeholder": {},
}
for phase, secret_mode, template_mode, destination in [
    ("normal", "0400", "0640", "decrypted"),
    ("early", "0600", "0440", "decrypted-for-user"),
]:
    secret_id = f"{phase}-secret"
    template_id = f"{phase}-template"
    placeholder = "{{ " + hashlib.sha256(secret_id.encode()).hexdigest() + " }}"
    profile["placeholder"][secret_id] = placeholder
    profile["secrets"][secret_id] = {
        "id": secret_id,
        "file": str(work / "source.age"),
        "owner": owner,
        "group": group,
        "mode": secret_mode,
        "name": secret_id,
        "path": str(work / destination / secret_id),
        "insert": {},
        "cleanPlaceholder": False,
    }
    profile["templates"][template_id] = {
        "name": template_id,
        "content": f"{phase}=" + placeholder + ";end\n",
        "trim": phase == "normal",
        "owner": owner,
        "group": group,
        "mode": template_mode,
        "path": str(work / destination / template_id),
    }
# The early template depends on a value installed only in the normal phase.
profile["templates"]["early-template"]["content"] = "early=" + profile["placeholder"]["normal-secret"] + ";end\n"
late = dict(profile["secrets"]["normal-secret"])
late.update(id="late-only", name="late-only", file=str(work / "source-late.age"), path=str(work / "decrypted" / "late-only"))
profile["secrets"]["late-only"] = late
profile["placeholder"]["late-only"] = "{{ " + hashlib.sha256(b"late-only").hexdigest() + " }}"
# A secret with its own path is written there, not into the generation.
custom = dict(profile["secrets"]["normal-secret"])
custom.update(id="custom-path", name="custom-path", mode="0644", path=str(work / "elsewhere" / "nested" / "custom-path"))
profile["secrets"]["custom-path"] = custom
profile["placeholder"]["custom-path"] = "{{ " + hashlib.sha256(b"custom-path").hexdigest() + " }}"
(work / "legacy.json").write_text(json.dumps(profile))
PY

vaultix -p legacy.json renc -i "$PWD/admin.agekey" -c "$PWD/cache"
vaultix -p legacy.json check
vaultix -p legacy.json plan > manifest.json

python3 - <<'PY'
import copy
import json
from pathlib import Path

work = Path.cwd()
legacy = json.loads(Path("legacy.json").read_text())
manifest = json.loads(Path("manifest.json").read_text())
assert set(manifest) == {"schemaVersion", "profile"}, "unexpected manifest envelope"
assert manifest["schemaVersion"] == 1, "unexpected manifest version"
artifacts = list((work / "cache" / "test").iterdir())
assert len(artifacts) == 2 and all(p.is_file() for p in artifacts), "expected two distinct host ciphertexts"
expected = copy.deepcopy(legacy)
for name, secret in expected["secrets"].items():
    resolved = Path(manifest["profile"]["secrets"][name]["file"])
    assert resolved in artifacts, "plan must resolve to a host ciphertext"
    secret["file"] = str(resolved)
assert manifest["profile"]["secrets"]["normal-secret"]["file"] == manifest["profile"]["secrets"]["early-secret"]["file"]
assert manifest["profile"]["secrets"]["late-only"]["file"] != manifest["profile"]["secrets"]["early-secret"]["file"]
assert manifest["profile"] == expected, "plan must preserve all metadata and bind host ciphertext"
assert str(work / "source.age") not in Path("manifest.json").read_text(), "source path leaked into manifest"
PY

# All following checks and deployments must use only the manifest and host key.
rm source.age source-late.age admin.agekey
vaultix -p manifest.json check
vaultix -p manifest.json plan > repeated-manifest.json
cmp manifest.json repeated-manifest.json

assert_deployment() {
  python3 - "$1" "$2" <<'PY'
import os
from pathlib import Path
import stat
import sys

work = Path.cwd()
expected_phases = set()
for phase, latest, link_name, files in [
    ("normal", int(sys.argv[1]), "decrypted", {
        "normal-secret": (b"manifest integration secret\n", 0o400),
        "late-only": (b"late phase secret\n", 0o400),
        "normal-template": (b"normal=manifest integration secret;end\n", 0o640),
    }),
    ("early", int(sys.argv[2]), "decrypted-for-user", {
        "early-secret": (b"manifest integration secret\n", 0o600),
        "early-template": (b"early=manifest integration secret\n;end\n", 0o440),
    }),
]:
    link = work / link_name
    generations = work / "mount" / phase
    if latest < 0:
        assert not os.path.lexists(link), f"{phase} link installed before its phase"
        assert not generations.exists(), f"{phase} generation installed before its phase"
        continue
    expected_phases.add(phase)
    assert link.is_symlink(), f"{phase} deployment link missing"
    assert os.readlink(link) == str(generations / str(latest)), f"{phase} link points to wrong generation"
    assert {p.name for p in generations.iterdir()} == {str(n) for n in range(latest + 1)}, \
        f"{phase} generations did not advance or were unexpectedly removed"
    for generation in range(latest + 1):
        directory = generations / str(generation)
        assert directory.is_dir() and not directory.is_symlink(), f"invalid {phase} generation directory"
        assert stat.S_IMODE(directory.stat().st_mode) == 0o751, f"wrong {phase} generation permissions"
        assert {p.name for p in directory.iterdir()} == set(files), f"wrong files installed in {phase} phase"
        for name, (content, mode) in files.items():
            path = directory / name
            metadata = path.lstat()
            assert stat.S_ISREG(metadata.st_mode), f"{name} is not a regular file"
            assert stat.S_IMODE(metadata.st_mode) == mode, f"wrong permissions for {name}"
            assert (metadata.st_uid, metadata.st_gid) == (os.getuid(), os.getgid()), f"wrong owner/group for {name}"
            assert path.read_bytes() == content, f"wrong deployed value for {name}"
    for name, (content, _) in files.items():
        assert (link / name).read_bytes() == content, f"wrong current value for {name}"
assert {p.name for p in (work / "mount").iterdir()} == expected_phases, "unexpected deployment phase"
assert not (work / "source.age").exists(), "source ciphertext unexpectedly restored"
PY
}

vaultix -p manifest.json deploy
assert_deployment 0 -1
python3 - <<'PY'
import os
from pathlib import Path
import stat

path = Path.cwd() / "elsewhere" / "nested" / "custom-path"
metadata = path.lstat()
assert stat.S_ISREG(metadata.st_mode), "custom path is not a regular file"
assert stat.S_IMODE(metadata.st_mode) == 0o644, "wrong permissions for the custom path"
assert (metadata.st_uid, metadata.st_gid) == (os.getuid(), os.getgid()), "wrong owner/group for the custom path"
assert path.read_bytes() == b"manifest integration secret\n", "wrong value at the custom path"
PY
# An unrelated normal-phase artifact must not be read or decrypted by --early.
late_artifact="$(python3 -c 'import json; print(json.load(open("manifest.json"))["profile"]["secrets"]["late-only"]["file"])')"
mv "$late_artifact" late-artifact.backup
vaultix -p manifest.json deploy --early
mv late-artifact.backup "$late_artifact"
assert_deployment 0 0

# Both phases must advance independently and keep their previous output intact.
vaultix -p manifest.json deploy
assert_deployment 1 0
vaultix -p manifest.json deploy --early
assert_deployment 1 1
vaultix -p manifest.json check

python3 - <<'PY'
import json
from pathlib import Path

manifest = json.loads(Path("manifest.json").read_text())
profile = manifest["profile"]
profile["settings"]["hostKeys"] = []
template = profile["templates"]["normal-template"]
profile["secrets"] = {"early-secret": profile["secrets"]["early-secret"]}
profile["placeholder"] = {"early-secret": profile["placeholder"]["early-secret"]}
profile["templates"] = {}
profile["beforeUserborn"] = ["early-secret"]
Path("all-early.json").write_text(json.dumps(manifest))

template["content"] = "literal template\n"
profile.update(secrets={}, placeholder={}, templates={"normal-template": template}, beforeUserborn=[])
Path("literal-template.json").write_text(json.dumps(manifest))
PY

# An empty normal phase must replace the previous generation, hiding its secrets.
vaultix -p all-early.json deploy
test "$(readlink decrypted)" = "$PWD/mount/normal/2"
test -d decrypted
test -z "$(ls -A decrypted/)"

vaultix -p literal-template.json deploy
printf 'literal template\n' | cmp - decrypted/normal-template
