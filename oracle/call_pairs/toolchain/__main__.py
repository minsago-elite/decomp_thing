"""Acquire, replay, or check the registered call-pair development toolchain."""

import argparse
import hashlib
import json
import os
import platform
import resource
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from itertools import combinations
from pathlib import Path

from .environment import construct, observe, root_digest, sandbox
from .metadata import (VerificationError, authenticate, check_file, check_lock, check_packages,
                       encode, package_file, require, resolve)


_DATA = Path(__file__).resolve().parents[3] / "benchmarks/call-pairs/development/toolchain"
_BUILD = Path(__file__).resolve().parents[3] / "build"
_KEY_ORIGIN = "https://ftp-master.debian.org/keys"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def local_path(argument):
    supplied = Path(argument)
    require(not supplied.is_symlink(), f"path must not be a symlink: {supplied}")
    path = supplied.resolve()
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


def separate(*paths):
    for left, right in combinations(paths, 2):
        require(not left.is_relative_to(right) and not right.is_relative_to(left),
                f"paths overlap: {left} and {right}")


def read_registration():
    expected = read_json(_DATA / "observed.lock.json")
    bindings = expected.get("bindings")
    require(expected.get("schema") == 2 and isinstance(bindings, dict),
            "expected a version 2 committed observation with root and input bindings")
    records = []
    for name, filename in (("profile", "profile.json"), ("packages", "packages.lock.json")):
        data = (_DATA / filename).read_bytes()
        commitment = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        require(bindings.get(name) == commitment, f"{filename} differs from committed observation")
        records.append(json.loads(data))
    return expected, *records


def check_manifest(root, expected):
    require(root_digest(root) == expected["bindings"].get("root_sha256"),
            "root manifest differs from committed observation")


def receipt(root, expected):
    info = root.lstat()
    return {"schema": 1, "device": info.st_dev, "inode": info.st_ino,
            "observation_sha256": hashlib.sha256(encode(expected).encode("utf-8")).hexdigest()}


def replay(inputs, pin, lock, scratch, root, report, expected):
    require(not root.exists() and not report.exists(), "replay requires a new root and report")
    verified = verify_inputs(inputs, pin, lock, scratch)
    owners = construct(root, inputs, verified)
    check_manifest(root, expected)
    proof = receipt(root, expected)
    result = {**observe(root, owners, pin), "schema": 2, "bindings": expected["bindings"]}
    for component in sorted(expected.keys() | result.keys()):
        require(component in expected and component in result
                and result[component] == expected[component],
                f"offline tool observations differ in {component}")
    check_manifest(root, expected)
    require(proof == receipt(root, expected), "root was replaced during replay")
    write_new(report, proof)
    print(f"verified tool observation {proof['observation_sha256']}: {report}", flush=True)


def check_root(root, report, expected):
    proof = receipt(root, expected)
    require(report.is_file() and not report.is_symlink(), f"missing replay receipt: {report}")
    commitment = encode(proof).encode("utf-8")
    with report.open("rb") as stream:
        require(stream.read(len(commitment) + 1) == commitment,
                "replay receipt differs from root identity or committed observation")
    check_manifest(root, expected)
    require(proof == receipt(root, expected), "root was replaced during verification")
    return proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("acquire", "verify"):
        commands.add_parser(action).add_argument("inputs")
    for action in ("replay", "check", "run"):
        command = commands.add_parser(action)
        if action == "replay":
            command.add_argument("inputs")
        command.add_argument("root")
        command.add_argument("report")
        if action == "run":
            command.add_argument("profile")
            command.add_argument("--optimization", required=True)
            command.add_argument("--version", action="store_true", required=True,
                                 help="run the driver identification probe")
    args = parser.parse_args()
    started = time.monotonic()
    try:
        require(platform.system() == "Linux" and platform.machine() == "x86_64",
                "the registered toolchain requires Linux x86-64")
        os.umask(0o022)
        scratch = _BUILD / "call-pair-toolchain-tmp"
        require(scratch.resolve() == scratch, "scratch directory must be worktree-local")
        if args.action in ("check", "run"):
            root, report = local_path(args.root), local_path(args.report)
            separate(root, report, scratch)
            expected, pin, _ = read_registration()
            if args.action == "check":
                proof = check_root(root, report, expected)
                print(f"verified tool observation {proof['observation_sha256']}: {root}", flush=True)
            else:
                require(args.profile in pin["drivers"], f"unregistered profile: {args.profile}")
                require(args.optimization in pin["optimizations"],
                        f"unregistered optimization: {args.optimization}")
                driver = [*pin["drivers"][args.profile], *pin["common_flags"],
                          args.optimization, "--version"]
                command = [*sandbox(root), "--", *driver]
                check_root(root, report, expected)
                subprocess.run(command, check=True, stdin=subprocess.DEVNULL, timeout=30)
        else:
            inputs = local_path(args.inputs)
            if args.action == "replay":
                root, report = local_path(args.root), local_path(args.report)
                separate(root, report, inputs, scratch)
            else:
                separate(inputs, scratch)
            scratch.mkdir(parents=True, exist_ok=True, mode=0o700)
            if args.action == "replay":
                expected, pin, lock = read_registration()
                replay(inputs, pin, lock, scratch, root, report, expected)
            else:
                pin = read_json(_DATA / "profile.json")
                lock = read_json(_DATA / "packages.lock.json")
                if args.action == "acquire":
                    acquire(inputs, pin, lock, scratch)
                else:
                    verify_inputs(inputs, pin, lock, scratch)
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
