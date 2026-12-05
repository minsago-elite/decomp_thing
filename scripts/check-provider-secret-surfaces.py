#!/usr/bin/env python3
"""Credential-free Docker build canary. Never publish unscanned command output."""
import argparse
import gzip
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import uuid

ROOT = Path(__file__).resolve().parent.parent
CHUNK = 1024 * 1024
KEYS = ("API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
        "AUTHORIZATION", "DECOMP_REQUEST_SECRET", "DECOMP_SENSITIVE_ENV")


class ScanFailure(Exception):
    pass


class CheckedReader:
    """Bounded binary scan, including matches straddling read boundaries."""
    def __init__(self, stream, canaries, surface):
        self.stream, self.canaries, self.surface = stream, canaries, surface
        self.carry = b""
        self.overlap = max(map(len, canaries)) - 1

    def read(self, size):
        chunk = self.stream.read(size)
        window = self.carry + chunk
        if any(needle in window for needle in self.canaries):
            raise ScanFailure(f"synthetic secret detected in {self.surface}")
        self.carry = window[-self.overlap:] if self.overlap else b""
        return chunk


def scan(stream, canaries, surface):
    reader = CheckedReader(stream, canaries, surface)
    while reader.read(CHUNK):
        pass


def scan_file(path, canaries, surface):
    with path.open("rb") as stream:
        scan(stream, canaries, surface)


def scan_archive(stream, canaries):
    """Inspect a Docker save stream, not the merged container filesystem.

    The outer reader checks archive bytes (including config/history, tar headers
    and raw layers). Inflate gzip entries as well; deleted files in older layers
    must still fail. Stream directly from the engine to avoid multi-GB disk copies.
    """
    checked = CheckedReader(stream, canaries, "image archive (layer or metadata)")
    members = {}
    manifest = None
    with tarfile.open(fileobj=checked, mode="r|", bufsize=CHUNK) as archive:
        for member in archive:
            if member.name in members:
                raise ScanFailure("duplicate image archive entries")
            members[member.name] = member.isfile()
            if not member.isfile():
                continue
            with archive.extractfile(member) as entry:
                if member.name == "manifest.json":
                    if member.size > 1024 * 1024:
                        raise ScanFailure("image manifest unexpectedly large")
                    manifest = json.load(entry)
                elif entry.peek(4).startswith(b"\x1f\x8b"):
                    # Newer Docker saves layers as digest-named blobs, not necessarily
                    # layer.tar. Inflate any gzip blob, before the manifest is known.
                    with gzip.GzipFile(fileobj=entry) as inflated:
                        scan(inflated, canaries, "compressed image layer")
                elif entry.peek(4).startswith(b"\x28\xb5\x2f\xfd"):
                    raise ScanFailure("unsupported compressed image layer")
                else:
                    # Consume every regular entry so tarfile cannot skip its data.
                    while entry.read(CHUNK):
                        pass
    while checked.read(CHUNK):
        pass
    if not isinstance(manifest, list) or len(manifest) != 1:
        raise ScanFailure("expected exactly one saved image")
    layers = manifest[0]["Layers"]
    config = manifest[0]["Config"]
    if not isinstance(layers, list) or not layers or config in layers:
        raise ScanFailure("invalid image layer inventory")
    for name in [config, *layers]:
        if not members.get(name):
            raise ScanFailure("missing image config or layer")
    return len(layers)


def scan_image(path, canaries):
    with path.open("rb") as stream:
        return scan_archive(stream, canaries)


def save_and_scan(engine, tag, env, root, canaries):
    stderr = root / "save.stderr"
    with stderr.open("wb") as err:
        with subprocess.Popen([engine, "save", tag], cwd=ROOT, env=env,
                              stdout=subprocess.PIPE, stderr=err) as process:
            try:
                count = scan_archive(process.stdout, canaries)
            except BaseException:
                process.kill()
                raise
            finally:
                process.stdout.close()
            status = process.wait()
    scan_file(stderr, canaries, "image save stderr")
    if status:
        raise ScanFailure(f"image save failed (exit {status})")
    return count


def captured(command, env, root, label, canaries):
    """Capture both streams privately; don't print a leaking command or output."""
    stdout, stderr = root / f"{label}.stdout", root / f"{label}.stderr"
    with stdout.open("wb") as out, stderr.open("wb") as err:
        result = subprocess.run(command, cwd=ROOT, env=env, stdout=out, stderr=err)
    scan_file(stdout, canaries, f"{label} stdout")
    scan_file(stderr, canaries, f"{label} stderr")
    if result.returncode:
        raise ScanFailure(f"{label} failed (exit {result.returncode})")
    return stdout


def qualify(engine):
    identifier = uuid.uuid4().hex
    values = {key: f"synthetic-{key.lower()}-{uuid.uuid4().hex}" for key in KEYS}
    env = dict(os.environ, **values)
    canaries = tuple(value.encode() for value in values.values())
    evidence = ROOT / "build/provider-secret-qualification"
    evidence.mkdir(parents=True, exist_ok=True)
    verdict = evidence / "summary.json"
    verdict.unlink(missing_ok=True)
    # These mimic accidental local credential files without touching any actual
    # configuration. The builder stage is inspected, including its COPY layer.
    planted = {
        ROOT / ".env": values["DECOMP_SENSITIVE_ENV"],
        ROOT / f".env.{identifier}": values["API_KEY"],
        ROOT / "frontend" / ".env": values["OPENAI_API_KEY"],
        ROOT / "frontend" / f".env.{identifier}": values["DECOMP_REQUEST_SECRET"],
        ROOT / f"{identifier}.pem": values["ANTHROPIC_API_KEY"],
        ROOT / f"{identifier}.key": values["AUTHORIZATION"],
        ROOT / f"{identifier}-credentials.json": values["DECOMP_REQUEST_SECRET"],
    }
    created = []
    tags = []
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    result = {"passed": False, "sourceCommit": source, "stages": {}}
    try:
        if subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT):
            raise ScanFailure("image qualification requires a clean source checkout")
        with tempfile.TemporaryDirectory(dir=evidence, prefix="private-") as scratch:
            root = Path(scratch)
            for path, value in planted.items():
                with path.open("x") as handle:
                    created.append(path)
                    handle.write(value + "\n")
            for stage in ("build", "runtime"):
                tag = f"decomp-secret-canary-{identifier}:{stage}"
                tags.append(tag)
                # Name-only build args probe accidental future ARG/ENV declarations
                # without embedding values in shell arguments or CI logs.
                args = [part for key in KEYS for part in ("--build-arg", key)]
                captured([engine, "build", "--target", stage, "--tag", tag,
                          *args, "."], env, root, f"{stage}-build", canaries)
                captured([engine, "history", "--no-trunc", tag], env, root,
                         f"{stage}-history", canaries)
                captured([engine, "image", "inspect", tag], env, root,
                         f"{stage}-config", canaries)
                count = save_and_scan(engine, tag, env, root, canaries)
                result["stages"][stage] = {"layersScanned": count, "historyScanned": True,
                                            "configScanned": True, "streamsScanned": True}
                print(f"{stage}: {count} layers, config, history and command streams clean")
            result["passed"] = True
    except ScanFailure as failure:
        result["failure"] = str(failure)
        raise
    finally:
        for path in created:
            path.unlink()
        for tag in tags:
            subprocess.run([engine, "image", "rm", tag], cwd=ROOT,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result["passed"] and (subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT)
                                 or subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                                            text=True).strip() != source):
            result["passed"] = False
            result["failure"] = "source changed during qualification"
        verdict.write_text(json.dumps(result, indent=2) + "\n")
    if not result["passed"]:
        raise ScanFailure(result["failure"])
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", default="docker", choices=("docker", "podman"))
    args = parser.parse_args()
    def interrupted(_signal, _frame):
        raise ScanFailure("secret surface verification interrupted")

    signal.signal(signal.SIGTERM, interrupted)
    try:
        return qualify(args.engine)
    except ScanFailure as failure:
        print(str(failure), file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, EOFError):
        # Malformed input may contain canaries in exception messages or paths.
        print("secret surface verification could not complete", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
