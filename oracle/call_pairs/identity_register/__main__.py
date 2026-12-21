"""Offline command line for the pinned call-pair identity register."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import tempfile

from .build import reconstruct
from .gitmeta import Git, require, sha256


ROOT = Path(__file__).resolve().parents[3]
PROFILE = ROOT / "benchmarks/call-pairs/development/identity-register/profile.json"


def write_new(output, data):
    # Publish atomically only after reconstruction and without replacing an existing name.
    file = tempfile.NamedTemporaryFile(dir=output.parent, prefix=".register-", delete=False)
    temporary = Path(file.name)
    try:
        with file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.link(temporary, output)
    finally:
        temporary.unlink()


def execute(command, ledger, output, git, profile):
    with ledger.open("rb") as stream:
        data = reconstruct(git, profile, stream)
    if command == "build":
        write_new(output, data)
    else:
        with output.open("rb") as stream:
            require(stream.read(len(data) + 1) == data, "register differs from reconstructed canonical bytes")
    return sha256(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "verify"))
    parser.add_argument("ledger", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        hashed = execute(args.command, args.ledger, args.output, Git(ROOT), PROFILE.read_bytes())
    except OSError as exc:
        print(f"identity register: {exc.strerror}", file=sys.stderr)
        return 1
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        print(f"identity register: {exc}", file=sys.stderr)
        return 1
    print(f"sha256 {hashed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
