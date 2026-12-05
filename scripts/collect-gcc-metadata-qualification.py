"""Collect controller-owned qualification files without elevated privileges."""

import hashlib
import json
import os
from pathlib import Path
import stat
import sys


REPORT = "qualification.json"
DECLARATION = REPORT + ".orchestration-declaration.json"


def collect(source: Path, evidence: Path, capture_succeeded: bool) -> int:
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


if __name__ == "__main__":
    sys.exit(collect(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3] == "success"))
