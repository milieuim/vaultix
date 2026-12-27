"""Check each activation against the corresponding part of the baseline snapshot."""

import json
import os
import resource
import signal
import stat
import subprocess
import sys
from pathlib import Path

kind, work = sys.argv[1], Path(sys.argv[2])
baseline = json.loads(Path(__file__).with_name("expected.json").read_text())


def snapshot(root):
    entries = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        assert (info.st_uid, info.st_gid) == (os.getuid(), os.getgid()), path
        entry = {"mode": oct(stat.S_IMODE(info.st_mode))}
        if stat.S_ISLNK(info.st_mode):
            entry = {"link": os.readlink(path).replace(str(root), "$WORK")}
        elif stat.S_ISDIR(info.st_mode):
            entry["type"] = "directory"
        else:
            entry["content"] = path.read_bytes().decode()
        entries[str(path.relative_to(root))] = entry
    return entries


def verify(root, early=-1, normal=-1, cross=True):
    expected = {"mount": baseline["mount"]}
    for phase, link, latest in [("early", "decrypted-for-user", early), ("normal", "decrypted", normal)]:
        if latest < 0:
            continue
        directory = f"mount/{phase}"
        expected[link] = {"link": f"$WORK/{directory}/{latest}"}
        expected[directory] = baseline[directory]
        for generation in range(latest + 1):
            prefix = f"{directory}/{generation}"
            expected.update((p, v) for p, v in baseline.items() if p == prefix or p.startswith(prefix + "/"))
    if normal >= 0:
        expected.update((p, v) for p, v in baseline.items() if p.startswith("elsewhere"))
    if normal < 0 or not cross:
        expected.pop("mount/early/0/cross", None)
    actual = snapshot(root)
    for path in sorted(actual.keys() | expected.keys()):
        assert actual.get(path) == expected.get(path), (path, actual.get(path), expected.get(path))
    return actual


def run(profile, *args, error=None, log_level="warn"):
    # Older versions log to stdout.
    result = subprocess.run(
        ["vaultix", "-p", profile, *args], check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        env={**os.environ, "RUST_LOG": log_level},
    )
    if error is None:
        assert result.returncode == 0 and b"ERROR" not in result.stdout, result.stdout
    else:
        assert result.returncode != 0 and error in result.stdout, (args, result.stdout)
    return result.stdout


run("deploy.json", "deploy", "--early")
verify(work, early=0)
if kind == "manifest":
    # The second substitution in 'several' must not log the first one's plaintext.
    trace = run("deploy.json", "deploy", log_level="trace")
    assert b"TRACE" in trace
    for plaintext in (b"plain value", b"padded value", b"a" * 64):
        assert plaintext not in trace, "decrypted content in trace output"
else:
    run("deploy.json", "deploy")
verify(work, early=0, normal=0)
run("deploy.json", "deploy")
verify(work, early=0, normal=1)
run("deploy.json", "deploy", "--early")
final = verify(work, early=1, normal=1)

# The cross-path secret needs an existing early link. Omit it for a fresh normal-first run.
fresh = work.with_name("fresh")
(fresh / "mount").mkdir(parents=True)
profile = json.loads(Path("deploy.json").read_text().replace(str(work), str(fresh)))
if kind == "manifest":
    normal = profile["normal"]
    assert {task["value"] for task in normal["secrets"]} >= {"same-a", "same-b", "overwritten"}
    normal["secrets"] = [task for task in normal["secrets"] if task["value"] != "cross"]
    del normal["values"]["cross"]
else:
    del profile["secrets"]["cross"]
    del profile["placeholder"]["cross"]
Path("fresh.json").write_text(json.dumps(profile))
run("fresh.json", "deploy")
verify(fresh, normal=0, cross=False)
run("fresh.json", "deploy", "--early")
verify(fresh, early=0, normal=0, cross=False)

# Only the current binary supports manifests. Keep profile mode usable with pre-stack builds.
if kind == "manifest":
    for error in [b"missing value", b"unreferenced value", b"invalid mode"]:
        invalid = json.loads(Path("deploy.json").read_text())
        if error == b"missing value":
            invalid["normal"]["templates"][0]["placeholders"] = {"unknown": "missing"}
        elif error == b"unreferenced value":
            invalid["normal"]["values"]["extra"] = invalid["normal"]["values"]["plain"]
        else:
            invalid["normal"]["secrets"][0]["install"]["mode"] = 0o10000
        Path("invalid.json").write_text(json.dumps(invalid))
        for operation in ["check", "plan", "deploy"]:
            run("invalid.json", operation, error=error)
            assert snapshot(work) == final

    # Fail after staging other files. Check the link, generations, custom files
    # and temporary paths, including the case of a failed first activation.
    for task_type, target in [
        ("secrets", {"generation": "plain/child"}),
        ("templates", {"generation": "plain/child"}),
        ("templates", {"path": str(work / "elsewhere/custom/child")}),
        ("templates", {"path": str(work / "mount/normal/1/child")}),
    ]:
        invalid = json.loads(Path("deploy.json").read_text())
        normal = invalid["normal"]
        # Change the pending custom write so an early publish would be visible.
        custom = next(task for task in normal["secrets"] if task["value"] == "custom")
        custom["install"]["mode"] = 0o600
        normal[task_type][-1]["install"]["target"] = target
        Path("failed.json").write_text(json.dumps(invalid))
        run("failed.json", "deploy", error=b"stage ")
        assert snapshot(work) == final

    # A real short write followed by EFBIG. Ignore SIGXFSZ only in this child
    # so deploy can propagate the write error and clean up the transaction.
    def limit_writes():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (1, 1))

    result = subprocess.run(["vaultix", "-p", "deploy.json", "deploy"],
                            preexec_fn=limit_writes, capture_output=True)
    assert result.returncode > 0 and b"stage " in result.stderr, result.stderr
    assert snapshot(work) == final

    first = work.with_name("first")
    (first / "mount").mkdir(parents=True)
    invalid = json.loads(Path("deploy.json").read_text().replace(str(work), str(first)))
    invalid["early"]["templates"][0]["install"]["target"] = {"generation": "early-only/child"}
    Path("failed.json").write_text(json.dumps(invalid))
    run("failed.json", "deploy", "--early", error=b"stage ")
    assert set(snapshot(first)) == {"mount", "mount/early"}

    # Only normal needs insert.age. The early template still needs plain.age.
    Path("insert.age").unlink()
    run("profile.json", "deploy", "--early")
    assert (work / "decrypted-for-user/early-template").read_bytes() == b"x=plain value\n"
    run("profile.json", "plan", error=b"insert.age")
    Path("plain.age").unlink()
    run("profile.json", "deploy", "--early", error=b"plain.age")
    empty = json.loads(Path("profile.json").read_text())
    empty["beforeUserborn"] = []
    Path("empty.json").write_text(json.dumps(empty))
    before = snapshot(work)
    run("empty.json", "deploy", "--early")
    assert snapshot(work) == before

print(json.dumps(final, indent=1, sort_keys=True))
