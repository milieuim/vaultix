"""Writes the legacy profile of the parity check. Usage: profile.py INPUTS WORK."""

import grp
import hashlib
import json
import os
import pwd
import sys
from pathlib import Path

inputs, work = Path(sys.argv[1]), Path(sys.argv[2])
owner = pwd.getpwuid(os.getuid()).pw_name
group = grp.getgrgid(os.getgid()).gr_name
normal, early = work / "decrypted", work / "decrypted-for-user"


def placeholder(name):
    return "{{ " + hashlib.sha256(name.encode()).hexdigest() + " }}"


def secret(id, source, path, mode="0400", **extra):
    value = {
        "id": id,
        "name": id,
        "file": str(inputs / source),
        "owner": owner,
        "group": group,
        "mode": mode,
        "path": str(path),
        "insert": {},
        "cleanPlaceholder": False,
    }
    value.update(extra)
    return value


def template(name, content, path, mode="0440", trim=True):
    return {
        "name": name,
        "content": content,
        "trim": trim,
        "owner": owner,
        "group": group,
        "mode": mode,
        "path": str(path),
    }


inserts = {
    "a" * 64: {"order": 0, "content": "first"},
    "b" * 64: {"order": 1, "content": "second"},
}
secrets = {
    "plain": secret("plain", "plain.age", normal / "plain"),
    # Same source as `plain`, in a subdirectory of the generation.
    "nested": secret("nested", "plain.age", normal / "sub/dir/nested", "640", name="sub/dir/nested"),
    "custom": secret("custom", "padded.age", work / "elsewhere/custom", "0644"),
    "inserted": secret("inserted", "insert.age", normal / "inserted", "0600", insert=inserts),
    "cleaned": secret("cleaned", "insert.age", normal / "cleaned", cleanPlaceholder=True),
    "early-only": secret("early-only", "padded.age", early / "early-only", "0600"),
    # Installed by the normal phase, through the link of the early phase.
    "cross": secret("cross", "plain.age", early / "cross", "0600"),
    # Two secrets with the same destination and content.
    "same-a": secret("same-a", "plain.age", normal / "same", "0600", name="same"),
    "same-b": secret("same-b", "plain.age", normal / "same", "0600", name="same"),
    # Overwritten by the template `overwrite`.
    "overwritten": secret("overwritten", "padded.age", normal / "overwrite", "0600", name="overwrite"),
}
templates = {
    "several": template(
        "several",
        "a=" + placeholder("plain") + ";b=" + placeholder("custom") + ";a=" + placeholder("plain") + "\n",
        normal / "several",
    ),
    "untrimmed": template("untrimmed", "[" + placeholder("custom") + "]\n", normal / "untrimmed", trim=False),
    "from-insert": template("from-insert", placeholder("inserted") + "\n", work / "elsewhere/from-insert", "0600"),
    "literal": template("literal", "no secrets here\n", normal / "literal"),
    "overwrite": template("overwrite", "template wins\n", normal / "overwrite"),
    # An early template that reads a secret of the normal phase.
    "early-template": template("early-template", "x=" + placeholder("plain") + "\n", early / "early-template"),
}
profile = {
    "settings": {
        "decryptedMountPoint": str(work / "mount"),
        "decryptedDir": str(normal),
        "decryptedDirForUser": str(early),
        "hostIdentifier": "parity",
        "hostPubkey": (inputs / "host-key.pub").read_text().strip(),
        "hostKeys": [{"type": "ed25519", "path": str(inputs / "host-key")}],
        "cacheInStore": str(inputs / "cache/parity"),
    },
    "secrets": secrets,
    "templates": templates,
    "beforeUserborn": ["early-only", "early-template"],
    "placeholder": {name: placeholder(name) for name in secrets},
}
(inputs / "profile.json").write_text(json.dumps(profile, indent=1))
