"""Collect controller-owned qualification files without elevated privileges."""

import fnmatch
import hashlib
import json
import os
from pathlib import Path
import stat
import sys


REPORT = "qualification.json"
DECLARATION = REPORT + ".orchestration-declaration.json"


def collect(source: Path, evidence: Path | None, capture_succeeded: bool) -> int:
    errors = []
    collected = {}
    try:
        directory = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        if not capture_succeeded:
            return 0
        raise
    try:
        for name, limit in ((REPORT, 32 * 1024 * 1024), (DECLARATION, 2 * 1024 * 1024)):
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                continue
            except OSError as error:
                errors.append(f"{name}: {error}")
                continue
            try:
                with os.fdopen(fd, "rb") as selected:
                    if not stat.S_ISREG(os.fstat(selected.fileno()).st_mode):
                        raise ValueError("not a regular file")
                    data = selected.read(limit + 1)
                    if len(data) > limit:
                        raise ValueError("file exceeds its qualification byte bound")
                if evidence is not None:
                    # Exclusive creation also refuses symlinks or stale collection output.
                    with (evidence / name).open("xb") as output:
                        output.write(data)
                collected[name] = data
            except (OSError, ValueError) as error:
                errors.append(f"{name}: {error}")
    finally:
        os.close(directory)

    if REPORT in collected:
        try:
            report = json.loads(collected[REPORT])
            if report["schemaVersion"] != 2 or report["provider"] != "gcc-metadata-reference-owner-qualification-v2":
                raise ValueError("unexpected qualification report version")
            declaration = collected[DECLARATION]
            identity = report["orchestrationDeclaration"]
            if (identity["path"] != str(source / DECLARATION)
                    or type(identity["bytes"]) is not int
                    or identity["bytes"] != len(declaration)
                    or identity["sha256"] != hashlib.sha256(declaration).hexdigest()):
                raise ValueError("collected orchestration declaration differs from report identity")
        except (KeyError, ValueError, TypeError) as error:
            errors.append(f"qualification declaration binding: {error}")
    elif capture_succeeded:
        errors.append("completed capture has no collected qualification report")

    for error in errors:
        print(error, file=sys.stderr)
    return int(bool(errors))


def artifact_digests(evidence: Path) -> int:
    """Hash only descriptor-opened regular artifacts; preserve other obtainable digests."""
    errors = []
    rows = {}
    directory = os.open(evidence, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    flags = os.O_NOFOLLOW | os.O_NONBLOCK

    def regular_file(name, mode, open_flags):
        fd = os.open(name, open_flags | flags, dir_fd=directory)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("not a regular file")
            return os.fdopen(fd, mode)
        except BaseException:
            os.close(fd)
            raise

    def hash_file(name):
        with regular_file(name, "rb", os.O_RDONLY) as selected:
            digest = hashlib.file_digest(selected, "sha256").hexdigest()
        # Preserve the sha256sum escaping convention for unusual filenames.
        escaped = name.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")
        return ("\\" if escaped != name else "") + f"{digest}  {escaped}\n"

    try:
        for name in sorted(os.listdir(directory)):
            try:
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    raise ValueError("symbolic link is not an evidence artifact")
                if not name.startswith(".") and name != "collection-errors.log" and any(fnmatch.fnmatchcase(name, pattern)
                        for pattern in ("*.json", "*.log", "*.tar.gz", "*.env", "*-host.txt")):
                    rows[name] = hash_file(name)
            except (OSError, ValueError) as error:
                errors.append(f"evidence digest manifest: {name}: {error}")

        # Record all entry errors before hashing the error log itself.
        if errors:
            with regular_file("collection-errors.log", "a", os.O_WRONLY | os.O_APPEND) as log:
                log.writelines(error + "\n" for error in errors)
        rows["collection-errors.log"] = hash_file("collection-errors.log")
        fd = os.open("artifact-sha256.txt", os.O_WRONLY | os.O_CREAT | os.O_EXCL | flags,
                     0o644, dir_fd=directory)
        with os.fdopen(fd, "w") as manifest:
            manifest.writelines(rows[name] for name in sorted(rows))
    except (OSError, ValueError) as error:
        errors.append(f"evidence digest manifest: {error}")
    finally:
        os.close(directory)
    for error in errors:
        print(error, file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    if sys.argv[1] == "--verify":
        sys.exit(collect(Path(sys.argv[2]), None, True))
    if sys.argv[1] == "--digest":
        sys.exit(artifact_digests(Path(sys.argv[2])))
    sys.exit(collect(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3] == "success"))
