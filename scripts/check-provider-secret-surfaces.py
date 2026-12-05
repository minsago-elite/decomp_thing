#!/usr/bin/env python3
"""Credential-free Docker build canary. Never publish unscanned command output."""
import argparse
import gzip
import lzma
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import threading
import zipfile
import zlib
import uuid

ROOT = Path(__file__).resolve().parent.parent
CHUNK = 1024 * 1024
MAX_ARCHIVE_BYTES = 1024 ** 3
MAX_EXPANDED_BYTES = 4 * 1024 ** 3
MAX_ARCHIVE_ENTRIES = 100_000
MAX_ARCHIVE_DEPTH = 4
ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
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


class StrictTarInfo(tarfile.TarInfo):
    @classmethod
    def fromtarfile(cls, archive):
        try:
            return super().fromtarfile(archive)
        except (tarfile.InvalidHeaderError, tarfile.EmptyHeaderError,
                tarfile.TruncatedHeaderError) as failure:
            # tarfile normally treats these as EOF after the first member.
            raise tarfile.ReadError("invalid layer header") from failure


def is_plain_tar(header):
    if len(header) < tarfile.BLOCKSIZE:
        return False
    try:
        tarfile.TarInfo.frombuf(header[:tarfile.BLOCKSIZE], "utf-8", "surrogateescape")
        return True
    except tarfile.EOFHeaderError:
        return True  # Empty tar; scan_layer still requires a complete terminator.
    except tarfile.HeaderError:
        return False


def is_zip(name, magic):
    return name.lower().endswith((".jar", ".zip")) or magic.startswith(ZIP_MAGIC)


def inspect_zip(entry, size, canaries, scratch, depth=1, budget=None):
    """Inspect nested JAR/ZIP entries without extracting files or trusting filenames."""
    if budget is None:
        budget = [MAX_EXPANDED_BYTES, MAX_ARCHIVE_ENTRIES]
    if depth > MAX_ARCHIVE_DEPTH or size > MAX_ARCHIVE_BYTES:
        raise ScanFailure("nested image archive exceeds depth or size limit")
    # ZIP needs random access to the central directory. Only the current archive
    # and its parents are spooled, never a whole image or inflated layer.
    with tempfile.TemporaryFile(dir=scratch) as spool:
        reader = CheckedReader(entry, canaries, "image archive entry")
        written = 0
        while chunk := reader.read(CHUNK):
            written += len(chunk)
            if written > size or written > MAX_ARCHIVE_BYTES:
                raise ScanFailure("image archive exceeds size limit")
            spool.write(chunk)
        if written != size:
            raise ScanFailure("truncated image archive")
        spool.seek(0)
        try:
            with zipfile.ZipFile(spool) as archive:
                for info in archive.infolist():
                    budget[0] -= info.file_size
                    budget[1] -= 1
                    if budget[0] < 0 or budget[1] < 0:
                        raise ScanFailure("image archive exceeds expansion or entry limit")
                    with archive.open(info) as child:
                        if not info.is_dir() and is_zip(info.filename, child.peek(4)):
                            inspect_zip(child, info.file_size, canaries, scratch, depth + 1, budget)
                        else:
                            scan(child, canaries, "image archive entry")
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError,
                ValueError, zlib.error, lzma.LZMAError) as failure:
            raise ScanFailure("invalid or unreadable image archive entry") from failure


def scan_layer(stream, canaries, scratch, surface):
    """Require a valid tar, scan its raw bytes, and inspect embedded ZIP/JARs."""
    checked = CheckedReader(stream, canaries, surface)
    try:
        with tarfile.open(fileobj=checked, mode="r|", bufsize=CHUNK,
                          tarinfo=StrictTarInfo) as layer:
            for member in layer:
                if member.isfile():
                    with layer.extractfile(member) as entry:
                        if is_zip(member.name, entry.peek(4)):
                            inspect_zip(entry, member.size, canaries, scratch)
                        else:
                            # The checked tar reader already scans every raw byte.
                            while entry.read(CHUNK):
                                pass
            # tarfile has consumed the first zero block. Require the second and
            # all remaining padding to be zero, rather than accepting junk at EOF.
            if layer.fileobj.read(tarfile.BLOCKSIZE) != b"\0" * tarfile.BLOCKSIZE:
                raise ScanFailure("unsupported or invalid image layer: missing tar terminator")
            while padding := layer.fileobj.read(CHUNK):
                if padding.strip(b"\0"):
                    raise ScanFailure("unsupported or invalid image layer: nonzero tar padding")
    except (tarfile.TarError, OSError, EOFError) as failure:
        raise ScanFailure("unsupported or invalid image layer") from failure


def is_zstd(magic):
    # The first frame can be an ordinary data frame or any of the 16 skippable frames.
    return (magic == b"\x28\xb5\x2f\xfd" or
            (len(magic) == 4 and magic[1:] == b"\x2a\x4d\x18" and 0x50 <= magic[0] <= 0x5f))


def scan_zstd_layer(entry, canaries, scratch):
    # zstd CLI supports concatenated/skippable frames on Python versions without
    # a standard-library zstd decoder. Feed it concurrently to keep the scan streaming.
    try:
        process = subprocess.Popen(["zstd", "-q", "-d", "-c"], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError as failure:
        raise ScanFailure("unsupported or invalid image layer: zstd decoder unavailable") from failure
    failures = []

    def feed():
        try:
            with process.stdin:
                while chunk := entry.read(CHUNK):
                    process.stdin.write(chunk)
        except Exception as failure:
            failures.append(failure)

    feeder = threading.Thread(target=feed)
    feeder.start()
    try:
        scan_layer(process.stdout, canaries, scratch, "compressed image layer")
    finally:
        process.stdout.close()
        # On successful scan stdout reached EOF; otherwise stop the decoder to
        # release the feeder's pipe before joining it.
        if sys.exc_info()[0] is not None:
            process.kill()
        feeder.join()
        status = process.wait()
    if failures or status:
        raise ScanFailure("unsupported or invalid image layer: zstd decoding failed")


def scan_archive(stream, canaries):
    """Inspect a Docker save stream, not the merged container filesystem.

    The outer reader checks archive bytes, including config/history and tar
    headers. Validate and scan layer candidates before the manifest is known,
    then require every referenced layer to have passed tar parsing.
    """
    checked = CheckedReader(stream, canaries, "image archive (layer or metadata)")
    members = {}
    validated_layers = set()
    manifest = None
    scratch_parent = ROOT / "build"
    scratch_parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch_parent, prefix="image-scan-") as scratch:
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
                        continue
                    magic = entry.peek(512)
                    if magic.startswith(b"\x1f\x8b"):
                        with gzip.GzipFile(fileobj=entry) as inflated:
                            scan_layer(inflated, canaries, scratch, "compressed image layer")
                    elif is_zstd(magic[:4]):
                        scan_zstd_layer(entry, canaries, scratch)
                    elif is_plain_tar(magic):
                        scan_layer(entry, canaries, scratch, "image layer")
                    else:
                        # Metadata is allowed, but an unknown blob cannot satisfy a
                        # manifest layer reference even if its raw bytes were scanned.
                        while entry.read(CHUNK):
                            pass
                        continue
                    validated_layers.add(member.name)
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
    if any(name not in validated_layers for name in layers):
        raise ScanFailure("unsupported or invalid image layer")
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
