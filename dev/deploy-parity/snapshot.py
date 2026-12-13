"""Prints every entry under WORK with its type, mode, ownership and content."""

import json
import os
import stat
import sys
from pathlib import Path

work = Path(sys.argv[1])
entries = {}
for path in sorted(work.rglob("*")):
    info = path.lstat()
    entry = {"mode": oct(stat.S_IMODE(info.st_mode))}
    # Without root, deploy can only keep the owner of the deploying user.
    if (info.st_uid, info.st_gid) != (os.getuid(), os.getgid()):
        entry["owner"] = f"{info.st_uid}:{info.st_gid}"
    if stat.S_ISLNK(info.st_mode):
        entry = {"link": os.readlink(path).replace(str(work), "$WORK")}
    elif stat.S_ISDIR(info.st_mode):
        entry["type"] = "directory"
    else:
        entry["content"] = path.read_bytes().decode()
    entries[str(path.relative_to(work))] = entry
json.dump(entries, sys.stdout, indent=1, sort_keys=True)
print()
