"""Acquire or replay the registered call-pair development toolchain."""

import argparse
import json
import os
import platform
import resource
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .environment import construct, observe
from .metadata import (VerificationError, authenticate, check_file, check_lock, check_packages,
                       encode, package_file, require, resolve)


_DATA = Path(__file__).resolve().parents[3] / "benchmarks/call-pairs/development/toolchain"
_BUILD = Path(__file__).resolve().parents[3] / "build"
_KEY_ORIGIN = "https://ftp-master.debian.org/keys"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def local_path(argument):
    path = Path(argument).resolve()
    require(path.is_relative_to(_BUILD) and path != _BUILD, f"path must be under {_BUILD}: {path}")
    return path


def fetch(path, commitment, urls):
    if path.exists() or path.is_symlink():
        check_file(path, commitment)
        print(f"cached {commitment['sha256']} {commitment['size']} {path.name}", flush=True)
        return
    for url in urls:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".incoming-", delete=False) as file:
            incoming = Path(file.name)
        try:
            subprocess.run(
                ["curl", "-q", "--fail", "--silent", "--show-error", "--location",
                 "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "8",
                 "--max-time", "90", "--retry", "1", "--retry-max-time", "100",
                 "--max-filesize", str(commitment["size"]), "--output", str(incoming), url],
                check=True, timeout=200,
            )
            check_file(incoming, commitment)
            incoming.rename(path)
        except (OSError, subprocess.SubprocessError, VerificationError) as exc:
            print(f"acquisition failed for {url}: {exc}", file=sys.stderr, flush=True)
        else:
            print(f"acquired {commitment['sha256']} {commitment['size']} {url}", flush=True)
            return
        finally:
            incoming.unlink(missing_ok=True)
    raise VerificationError(f"unavailable authenticated bytes: {path.name}")


def inputs_lock(inputs, pin, lock, scratch):
    index = authenticate(inputs, pin, scratch)
    resolved = resolve(index, pin)
    check_lock(resolved, lock)
    return resolved


def verify_inputs(inputs, pin, lock, scratch):
    verified = inputs_lock(inputs, pin, lock, scratch)
    check_packages(inputs, verified)
    return verified


def acquire(inputs, pin, lock, scratch):
    inputs.mkdir(parents=True, exist_ok=True)
    for key in pin["keys"]:
        fetch(inputs / key["name"], key, [f"{_KEY_ORIGIN}/{key['name']}"])
    bases = [pin["snapshot"], pin["archive_fallback"]]
    fetch(inputs / "InRelease", pin["release"],
          [f"{base}/dists/trixie/InRelease" for base in bases])
    index = pin["index"]
    digest_path = f"{Path(index['path']).parent}/by-hash/SHA256/{index['sha256']}"
    fetch(inputs / "Packages.xz", index,
          [f"{pin['snapshot']}/dists/trixie/{index['path']}",
           f"https://deb.debian.org/debian/dists/trixie/{digest_path}",
           f"{pin['archive_fallback']}/dists/trixie/{index['path']}"])
    verified = inputs_lock(inputs, pin, lock, scratch)
    package_cache = inputs / "packages"
    require(not package_cache.is_symlink(), "package cache must be worktree-local")
    package_cache.mkdir(exist_ok=True)

    def download(row):
        fetch(package_file(inputs, row), row, [f"{base}/{row['path']}" for base in bases])

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(download, verified["packages"]))


def write_new(path, value):
    with path.open("x", encoding="utf-8") as stream:
        stream.write(encode(value))


def replay(inputs, pin, lock, scratch, root, report):
    require(not root.exists() and not report.exists(), "replay requires a new root and report")
    require(not root.is_relative_to(inputs) and not inputs.is_relative_to(root),
            "replay root and acquisition directory must be separate")
    verified = verify_inputs(inputs, pin, lock, scratch)
    owners = construct(root, inputs, verified)
    result = observe(root, owners, pin)
    write_new(report, result)
    expected = read_json(_DATA / "observed.lock.json")
    for component in expected.keys() | result.keys():
        require(result.get(component) == expected.get(component),
                f"offline tool observations differ in {component}; inspect {report}")
    print(f"verified tool observations: {report}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("acquire", "verify", "replay"):
        command = commands.add_parser(action)
        command.add_argument("inputs")
        if action == "replay":
            command.add_argument("root")
            command.add_argument("report")
    args = parser.parse_args()
    started = time.monotonic()
    try:
        require(platform.system() == "Linux" and platform.machine() == "x86_64",
                "the registered toolchain requires Linux x86-64")
        os.umask(0o022)
        inputs = local_path(args.inputs)
        scratch = _BUILD / "call-pair-toolchain-tmp"
        require(scratch.resolve() == scratch, "scratch directory must be worktree-local")
        scratch.mkdir(parents=True, exist_ok=True, mode=0o700)
        pin = read_json(_DATA / "profile.json")
        lock = read_json(_DATA / "packages.lock.json")
        if args.action == "acquire":
            acquire(inputs, pin, lock, scratch)
        elif args.action == "verify":
            verify_inputs(inputs, pin, lock, scratch)
        else:
            replay(inputs, pin, lock, scratch, local_path(args.root), local_path(args.report))
    except (VerificationError, OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f"{args.action} failed: {exc}", file=sys.stderr)
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            print(exc.stderr, file=sys.stderr)
        return 1
    finally:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        print(f"{args.action} elapsed={time.monotonic() - started:.3f}s "
              f"self_maxrss={usage.ru_maxrss}KiB "
              f"children_maxrss={children.ru_maxrss}KiB", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
