"""Command-line acquisition and offline replay for the registered Debian screen."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from .audit import compare
from .enumerate import enumerate_rows
from .inputs import PROFILE_ROOT, acquire, authenticate_release, profile, validate_bytes


BUILD = PROFILE_ROOT.parents[3] / "build"


def build_path(value):
    path = Path(value).resolve()
    if not path.is_relative_to(BUILD.resolve()) or BUILD.resolve() != BUILD:
        raise argparse.ArgumentTypeError("use a path under this checkout's build directory")
    return path


@contextmanager
def verified_indexes(root, registration, scratch):
    signers = authenticate_release(root, registration, scratch)
    with ExitStack() as stack:
        streams = {}
        for path, pin in registration["indexes"].items():
            stream = stack.enter_context((root / path).open("rb"))
            validate_bytes(stream, pin, path)
            streams[path] = stream
        yield streams, signers


def replay(root, registration, quarantine, scratch, output):
    if output.exists():
        raise FileExistsError(output)
    with verified_indexes(root, registration, scratch) as (streams, signers):
        with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".ledger-") as temporary:
            counts = enumerate_rows(streams, registration, quarantine, signers, temporary)
            temporary.flush()
            os.fchmod(temporary.fileno(), 0o444)
            output.hardlink_to(temporary.name)
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    for command in ("acquire", "replay", "audit"):
        sub = subcommands.add_parser(command)
        sub.add_argument("--inputs", type=build_path, required=True)
        sub.add_argument("--scratch", type=build_path, required=True)
        if command == "replay":
            sub.add_argument("--output", type=build_path, required=True)
        elif command == "audit":
            sub.add_argument("--ledger", type=build_path, required=True)
    options = parser.parse_args()
    try:
        options.scratch.mkdir(parents=True, exist_ok=True)
        registration = profile()
        start = time.monotonic()
        if options.command == "acquire":
            acquire(options.inputs, registration, options.scratch)
            result = {"status": "acquired_and_authenticated"}
        elif options.command == "audit":
            with verified_indexes(options.inputs, registration, options.scratch) as (streams, _):
                with options.ledger.open("rb") as ledger:
                    result = compare(streams, ledger)
        else:
            quarantine = json.loads((PROFILE_ROOT / "quarantine-v1.json").read_bytes())
            result = replay(options.inputs, registration, quarantine, options.scratch, options.output)
        elapsed = round(time.monotonic() - start, 3)
        with Path("/proc/self/status").open(encoding="ascii") as status:
            rss = next((int(line.split()[1]) for line in status if line.startswith("VmHWM:")), None)
        print(json.dumps({"result": result, "elapsed_seconds": elapsed, "peak_rss_kib": rss}, sort_keys=True))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"{options.command}: {error}", file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            print(error.stderr.decode("utf-8", errors="replace"), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
